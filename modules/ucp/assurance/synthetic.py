"""Governed synthetic data for evaluations (architecture §29.4.2): deterministic (seeded), fictional, no real persons.

Name pools mirror the token-frequency structure of naming traditions (some draw from a few very common family names,
some from many rare ones), because that structure, not the names themselves, drives matching error rates. Frequencies
are coarse approximations for evaluation, not demographic statistics.
"""
from __future__ import annotations

import random

POOLS = {
    # origin: (given names, family names, family-name concentration: share drawn from the 5 most common)
    "anglo": (["Oliver", "Amelia", "Harry", "Isla", "George", "Ava", "Noah", "Mia", "Jack", "Ivy", "Leo", "Grace", "Arthur", "Freya", "Oscar",
               "Lily", "Henry", "Rosie", "Theo", "Ella"],
              ["Ashdown", "Barrow", "Calloway", "Denholm", "Everly", "Fairbank", "Goodwin", "Hartley", "Ingram", "Jessop", "Kingsley", "Lowther",
               "Marlow", "Northcott", "Oakley", "Pemberton", "Quayle", "Radford", "Stanton", "Thornbury", "Underwood", "Vance", "Whitlock",
               "Yardley"], 0.15),
    "arabic": (["Mohammed", "Ahmed", "Ali", "Omar", "Fatima", "Aisha", "Hassan", "Hussein", "Mariam", "Khalid", "Yusuf", "Layla", "Ibrahim",
                "Zainab", "Abdullah", "Noor", "Mustafa", "Huda", "Tariq", "Samira"],
               ["Al-Hassan", "Haddad", "Khalil", "Mansour", "Nasser", "Saleh", "Rahman", "Aziz", "Farouk", "Hamdan", "Jaber", "Karim", "Qasim",
                "Sabri", "Taha", "Yassin", "Zaki", "Bakr", "Darwish", "Fakhoury"], 0.35),
    "chinese": (["Wei", "Fang", "Jing", "Lei", "Min", "Yan", "Jun", "Hui", "Ying", "Tao", "Xin", "Bo", "Lan", "Ning", "Qiang", "Mei", "Hao", "Li",
                 "Yun", "Chen"],
                ["Wang", "Li", "Zhang", "Liu", "Chen", "Yang", "Huang", "Zhao", "Wu", "Zhou", "Xu", "Sun", "Ma", "Zhu", "Hu", "Guo", "He", "Lin",
                 "Gao", "Luo"], 0.45),
    "korean": (["Min-jun", "Seo-yeon", "Ji-ho", "Ha-eun", "Do-yun", "Ji-woo", "Eun-woo", "Su-ah", "Si-woo", "Ye-jin", "Jun-seo", "Chae-won",
                "Hyun-woo", "Da-eun", "Ye-jun", "Seo-ah", "Jin", "Hana", "Tae", "Soo"],
               ["Kim", "Lee", "Park", "Choi", "Jung", "Kang", "Cho", "Yoon", "Jang", "Lim", "Han", "Oh", "Seo", "Shin", "Kwon", "Hwang", "Ahn",
                "Song", "Yoo", "Hong"], 0.55),
    "hispanic": (["Sofía", "Mateo", "Valentina", "Santiago", "Camila", "Sebastián", "Lucía", "Diego", "Isabella", "Martín", "María José",
                  "Juan Pablo", "Ximena", "Nicolás", "Renata", "Emiliano", "Paula", "Tomás", "Regina", "Andrés"],
                 ["García", "Rodríguez", "Martínez", "Hernández", "López", "González", "Pérez", "Sánchez", "Ramírez", "Torres", "Flores", "Rivera",
                  "Gómez", "Díaz", "Cruz", "Morales", "Ortiz", "Gutiérrez", "Chávez", "Ramos"], 0.30),
    "slavic": (["Aleksandr", "Anastasiya", "Dmitriy", "Yekaterina", "Ivan", "Olga", "Sergey", "Tatyana", "Mikhail", "Irina", "Nikolay", "Yelena",
                "Pavel", "Svetlana", "Andrey", "Natalya", "Yuriy", "Mariya", "Oleg", "Vera"],
               ["Ivanov", "Smirnov", "Kuznetsov", "Popov", "Vasilyev", "Petrov", "Sokolov", "Mikhaylov", "Novikov", "Fyodorov", "Morozov",
                "Volkov", "Alekseyev", "Lebedev", "Semyonov", "Yegorov", "Pavlov", "Kozlov", "Stepanov", "Nikolayev"], 0.20),
}
ORIGINS = tuple(POOLS)


def _family(rnd: random.Random, origin: str) -> str:
    given, family, concentration = POOLS[origin]
    if rnd.random() < concentration:
        return rnd.choice(family[:5])
    return rnd.choice(family[5:])


def person(rnd: random.Random, origin: str) -> dict:
    given = rnd.choice(POOLS[origin][0])
    fam = _family(rnd, origin)
    if origin == "hispanic" and rnd.random() < 0.6:                         # two family names
        fam = f"{fam} {_family(rnd, origin)}"
    if origin == "arabic" and rnd.random() < 0.4:                           # patronymic chain
        given = f"{given} {rnd.choice(POOLS[origin][0])}"
    y, m, d = rnd.randrange(1950, 2006), rnd.randrange(1, 13), rnd.randrange(1, 29)
    return {"origin": origin, "name": f"{given} {fam}", "birth_date": f"{y:04d}-{m:02d}-{d:02d}"}


def population(seed: int, per_origin: int) -> list[dict]:
    rnd = random.Random(seed)
    return [person(rnd, o) for o in ORIGINS for _ in range(per_origin)]


def watchlist(seed: int, per_origin: int) -> list[tuple]:
    """Fictional screening entries (ref, list, type, name, birth date), drawn from the same pools."""
    rnd = random.Random(seed ^ 0x5A5A)
    out = []
    for o in ORIGINS:
        for i in range(per_origin):
            p = person(rnd, o)
            out.append((f"SYN-{o[:3].upper()}-{i:04d}", "SYNTHETIC-SANCTIONS", "SANCTIONS", p["name"], p["birth_date"] if rnd.random() < 0.8 else None))
    return out


def variant(rnd: random.Random, name: str) -> str:
    """A spelling a listed person might use: dropped hyphen, transposed order, a dropped middle name, case."""
    tokens = name.replace("-", " ").split() if rnd.random() < 0.5 else name.split()
    r = rnd.random()
    if r < 0.3 and len(tokens) > 1:
        tokens = tokens[-1:] + tokens[:-1]
    elif r < 0.5 and len(tokens) > 2:
        tokens.pop(1)
    return " ".join(tokens).upper() if rnd.random() < 0.3 else " ".join(tokens)
