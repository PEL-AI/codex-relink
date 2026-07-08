from __future__ import annotations

"""Randomized client fingerprints (browser profile, persona identity)."""

import random
from dataclasses import dataclass
from datetime import date


FIRST_NAMES = [
    "Alex",
    "Emma",
    "Olivia",
    "Ethan",
    "Mason",
    "Ava",
    "Sophia",
    "Lucas",
    "Noah",
    "Mia",
]

LAST_NAMES = [
    "Chen",
    "Smith",
    "Johnson",
    "Brown",
    "Garcia",
    "Miller",
    "Wilson",
    "Moore",
    "Taylor",
    "Anderson",
]

ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "en-CA,en;q=0.9",
]

SCREEN_SIZES = [
    "1920x1080",
    "1536x864",
    "1600x900",
    "1366x768",
]

SENTINEL_OBJECT_KEYS = [
    "location",
    "implementation",
    "URL",
    "documentURI",
    "compatMode",
]

SENTINEL_API_SIGNATURES = [
    "vendorSub-undefined",
    "plugins-undefined",
    "mimeTypes-undefined",
    "hardwareConcurrency-undefined",
]


@dataclass(frozen=True)
class PersonaProfile:
    full_name: str
    birthdate: str
    age: int


@dataclass(frozen=True)
class ClientProfile:
    family: str
    user_agent: str
    accept_language: str
    sec_ch_ua: str
    sec_ch_ua_full_version_list: str
    screen_size: str
    sentinel_locale: str
    sentinel_languages: str
    sentinel_api_signature: str
    sentinel_object_key: str


def _build_human_identity() -> PersonaProfile:
    age = random.randint(22, 31)
    today = date.today()
    year = today.year - age
    month = random.randint(1, 12)
    day = random.randint(1, 28)
    return PersonaProfile(
        full_name=f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}",
        birthdate=f"{year:04d}-{month:02d}-{day:02d}",
        age=age,
    )


def _build_chrome_fingerprint() -> ClientProfile:
    major = random.randint(142, 145)
    version = f"{major}.0.0.0"
    accept_language = random.choice(ACCEPT_LANGUAGES)
    return ClientProfile(
        family="chrome",
        user_agent=f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36",
        accept_language=accept_language,
        sec_ch_ua=f'"Google Chrome";v="{major}", "Not?A_Brand";v="8", "Chromium";v="{major}"',
        sec_ch_ua_full_version_list=f'"Chromium";v="{version}", "Not:A-Brand";v="99.0.0.0", "Google Chrome";v="{version}"',
        screen_size=random.choice(SCREEN_SIZES),
        sentinel_locale=accept_language.split(",", 1)[0],
        sentinel_languages=accept_language.replace(";q=0.9", ""),
        sentinel_api_signature=random.choice(SENTINEL_API_SIGNATURES),
        sentinel_object_key=random.choice(SENTINEL_OBJECT_KEYS),
    )


def _build_firefox_fingerprint() -> ClientProfile:
    major = random.randint(133, 136)
    accept_language = random.choice(ACCEPT_LANGUAGES)
    return ClientProfile(
        family="firefox",
        user_agent=f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0",
        accept_language=accept_language,
        sec_ch_ua="",
        sec_ch_ua_full_version_list="",
        screen_size=random.choice(SCREEN_SIZES),
        sentinel_locale=accept_language.split(",", 1)[0],
        sentinel_languages=accept_language.replace(";q=0.9", ""),
        sentinel_api_signature=random.choice(SENTINEL_API_SIGNATURES),
        sentinel_object_key=random.choice(SENTINEL_OBJECT_KEYS),
    )


RUNTIME_IDENTITY = _build_human_identity()
CHROME_FINGERPRINT = _build_chrome_fingerprint()
FIREFOX_FINGERPRINT = _build_firefox_fingerprint()
