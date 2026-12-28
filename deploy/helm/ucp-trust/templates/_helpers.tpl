{{- define "ucp.name" -}}{{ .Release.Name }}-ucp-trust{{- end -}}
{{- define "ucp.labels" -}}
app.kubernetes.io/name: ucp-trust
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "ucp.selector" -}}
app.kubernetes.io/name: ucp-trust
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "ucp.secret" -}}{{ required "existingSecret must name a Secret holding UCP_PLATFORM_KEY and the profile's credentials" .Values.existingSecret }}{{- end -}}
{{- define "ucp.check" -}}
{{- if not (has .Values.profile (list "sqlite" "production")) -}}{{ fail "profile must be sqlite or production" }}{{- end -}}
{{- if and (eq .Values.profile "sqlite") (or (gt (int .Values.replicas) 1) .Values.autoscaling.enabled) -}}
{{ fail "the sqlite profile keeps state in files on one volume: replicas must be 1 and autoscaling disabled" }}
{{- end -}}
{{- if not (hasPrefix "https://" .Values.origin) -}}{{ fail "origin must be an https URL" }}{{- end -}}
{{- if and .Values.tls.clientCASecretName (not .Values.tls.secretName) -}}{{ fail "tls.clientCASecretName needs tls.secretName" }}{{- end -}}
{{- if and .Values.metrics.alerts.enabled (not .Values.metrics.serviceMonitor.enabled) -}}{{ fail "metrics.alerts needs metrics.serviceMonitor.enabled: without the numbers no alert can fire" }}{{- end -}}
{{- end -}}
{{- define "ucp.host" -}}{{ (urlParse .Values.origin).hostname }}{{- end -}}
{{- define "ucp.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile: {type: RuntimeDefault}
{{- end -}}
{{- define "ucp.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}
{{- define "ucp.env" -}}
- name: UCP_PROFILE
  value: {{ .Values.profile | quote }}
- name: UCP_RP_ORIGIN
  value: {{ .Values.origin | quote }}
- name: UCP_LOG_FORMAT
  value: json
- name: UCP_ENVIRONMENT
  value: {{ .Values.environment | quote }}
{{- if .Values.tls.secretName }}
- name: UCP_TLS_CERT
  value: /etc/ucp/tls/tls.crt
- name: UCP_TLS_KEY
  value: /etc/ucp/tls/tls.key
{{- if .Values.tls.clientCASecretName }}
- name: UCP_TLS_CLIENT_CA
  value: /etc/ucp/client-ca/ca.crt
- name: UCP_TLS_REQUIRE_CLIENT_CERT
  value: {{ ternary "1" "0" .Values.tls.requireClientCert | quote }}
{{- end }}
{{- end }}
{{- with .Values.trustedProxies }}
- name: UCP_TRUSTED_PROXIES
  value: {{ join "," . | quote }}
{{- end }}
{{- with .Values.rateLimits }}
- name: UCP_RATE_LIMITS
  value: {{ toJson . | quote }}
{{- end }}
{{- if .Values.signup.enabled }}
- name: UCP_SIGNUP
  value: "on"
- name: UCP_SIGNUP_TERMS_URL
  value: {{ required "signup.termsUrl is needed when signup.enabled is true" .Values.signup.termsUrl | quote }}
{{- end }}
{{- if .Values.smtp.host }}
- name: UCP_SMTP_HOST
  value: {{ .Values.smtp.host | quote }}
- name: UCP_SMTP_PORT
  value: {{ .Values.smtp.port | quote }}
- name: UCP_SMTP_SECURITY
  value: {{ .Values.smtp.security | quote }}
- name: UCP_SMTP_FROM
  value: {{ .Values.smtp.from | quote }}
{{- end }}
{{- if .Values.otel.endpoint }}
- name: UCP_OTLP_ENDPOINT
  value: {{ .Values.otel.endpoint | quote }}
- name: UCP_TRACE_SAMPLE_RATIO
  value: {{ .Values.otel.sampleRatio | quote }}
{{- end }}
{{- if eq .Values.profile "production" }}
- name: UCP_PG_SCHEMA
  value: {{ .Values.production.pgSchema | quote }}
- name: UCP_PKCS11_MODULE
  value: {{ .Values.production.pkcs11Module | quote }}
- name: UCP_PKCS11_TOKEN
  value: {{ .Values.production.pkcs11Token | quote }}
- name: UCP_REDIS_REPLICAS
  value: {{ .Values.production.redisReplicas | quote }}
{{- else }}
- name: UCP_DATA_DIR
  value: /data
- name: UCP_JOBS_INTERVAL
  value: {{ .Values.sqlite.jobsIntervalSeconds | quote }}
{{- end }}
{{- end -}}

{{- define "ucp.scheme" -}}{{ if .Values.tls.secretName }}HTTPS{{ else }}HTTP{{ end }}{{- end -}}
