"""Docker Engine ComputeRuntime (architecture §25.2): workloads run as containers, and attestation measures the artifact
inside the running container rather than trusting what was submitted.

- `deploy` refuses unsigned artifacts, untrusted signers, signatures that do not match the artifact, and placements
  outside the caller's sovereign domain, before anything reaches the engine. The artifact is then copied into a new
  container (no network, all capabilities dropped, no privilege escalation, memory and process limits) that is labelled
  with its tenant, placement and digest.
- `attest` hashes /workload/artifact inside the container (`docker exec sha256sum`), refuses if the container is not
  running or the measurement differs from the deployed digest, and signs UCB evidence {1: SHA-256 digest, 2: nonce,
  3: placement, 4: deployment, 5: image id} with the runtime's attestation key.
- `identity` issues a short-lived workload credential (one hour).

The attestation key here is a process key, standing in for the node key a confidential-computing or TPM-backed runtime
holds; the evidence format and the verification path are the same. Uses the docker CLI, so it works with any engine the
CLI can reach (Docker Desktop, Colima, a remote host through DOCKER_HOST).
"""
from __future__ import annotations

import atexit
import hashlib
import io
import secrets
import subprocess
import tarfile
import uuid

from ucp_contracts import ComputeRuntime, Invalid, NotFound, Permission, Unavailable
from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

HOUR_NS = 3_600_000_000_000


class DockerComputeRuntime(ComputeRuntime):
    def __init__(self, trusted_signers: dict, locations: dict | None = None, image: str = "alpine:3.20", docker: str = "docker",
                 remove_on_exit: bool = True):
        self._trusted = trusted_signers                   # signer name -> Ed25519 public key
        self._locations = locations or {"eu": {"eu-west-a", "eu-central-b"}, "us": {"us-east-a"}, "in": {"in-south-a"}}
        self.image, self.docker = image, docker
        self._att_secret = secrets.token_bytes(32)
        self._created: list[str] = []
        if remove_on_exit:
            atexit.register(self.close)

    def _d(self, *args, input: bytes | None = None, check=True) -> subprocess.CompletedProcess:
        try:
            r = subprocess.run([self.docker, *args], input=input, capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as ex:
            raise Unavailable(f"container engine unreachable: {ex}") from None
        if check and r.returncode != 0:
            err = r.stderr.decode(errors="replace")
            if "No such container" in err or "No such object" in err:
                raise NotFound(err.strip())
            raise Unavailable(f"docker {args[0]} failed: {err.strip()[:300]}")
        return r

    @staticmethod
    def _name(ref: str) -> str:
        if not isinstance(ref, str) or not ref.startswith("dep-") or not ref[4:].replace("-", "").isalnum():
            raise NotFound(repr(ref))
        return f"ucp-cmp-{ref[4:]}"

    def deploy(self, ctx, spec):
        artifact, sig, signer, place = spec.get("artifact"), spec.get("signature"), spec.get("signer"), spec.get("placement")
        if not sig or not signer:
            raise Permission("unsigned artifacts are rejected")
        pk = self._trusted.get(signer)
        if pk is None:
            raise Permission(f"signer {signer} is not trusted")
        digest = hashlib.sha256(artifact).digest()
        if not ed25519.verify(pk, digest, sig):
            raise Invalid("artifact signature does not verify")
        if place not in self._locations.get(ctx.sovereign, set()):
            raise Permission(f"placement {place} is outside sovereign domain {ctx.sovereign}")
        ref = f"dep-{uuid.uuid4()}"
        name = self._name(ref)
        self._d("create", "--name", name, "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", "64m", "--pids-limit", "64", "--label", "ucp.workload=1", "--label", f"ucp.tenant={ctx.tenant}",
                "--label", f"ucp.sovereign={ctx.sovereign}", "--label", f"ucp.placement={place}", "--label", f"ucp.digest={digest.hex()}",
                self.image, "sleep", "86400")
        self._created.append(name)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for path, data, mode in (("workload", None, 0o755), ("workload/artifact", artifact, 0o444)):
                info = tarfile.TarInfo(path)
                if data is None:
                    info.type, info.mode = tarfile.DIRTYPE, mode
                    tar.addfile(info)
                else:
                    info.size, info.mode = len(data), mode
                    tar.addfile(info, io.BytesIO(data))
        self._d("cp", "-", f"{name}:/", input=buf.getvalue())
        self._d("start", name)
        return ref

    def _labels(self, ref) -> tuple[dict, bool, str]:
        out = self._d("inspect", "--format", "{{json .Config.Labels}}|{{.State.Running}}|{{.Image}}", self._name(ref)).stdout.decode().strip()
        import json
        labels, running, image = out.split("|", 2)
        return json.loads(labels), running == "true", image

    def placement(self, deployment_ref):
        return self._labels(deployment_ref)[0]["ucp.placement"]

    def attest(self, deployment_ref, nonce):
        labels, running, image = self._labels(deployment_ref)
        if not running:
            raise Permission("workload is not running")
        measured = self._d("exec", self._name(deployment_ref), "sha256sum", "/workload/artifact").stdout.decode().split()[0]
        if measured != labels["ucp.digest"]:
            raise Permission("measured artifact differs from the deployed one")
        ev = ucb.encode({1: ucb.AlgBytes("SHA-256", bytes.fromhex(measured)), 2: bytes(nonce), 3: labels["ucp.placement"],
                         4: deployment_ref, 5: image})
        return {"evidence": ev, "signature": ed25519.sign(self._att_secret, ev)}

    def attestation_public_key(self):
        return ed25519.public_key(self._att_secret)

    def identity(self, deployment_ref, now_ns):
        labels, running, _ = self._labels(deployment_ref)
        if not running:
            raise Permission("workload is not running")
        return {"subject": f"workload:{labels['ucp.tenant']}:{deployment_ref}", "not_after_ns": now_ns + HOUR_NS}

    def undeploy(self, deployment_ref):
        self._d("rm", "-f", self._name(deployment_ref))

    def close(self):
        while self._created:
            self._d("rm", "-f", self._created.pop(), check=False)
