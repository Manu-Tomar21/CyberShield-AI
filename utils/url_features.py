
from urllib.parse import urlparse
import ipaddress
import re


FEATURE_COLUMNS = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS"
]


def extract_url_features(url):

    url = str(url).strip()
    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    hostname = hostname.lower()

    url_length = len(url)

    # IP address detection
    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    # Domain information
    domain_length = len(hostname)

    if hostname and not is_ip:
        domain_parts = hostname.split(".")
        tld_length = len(domain_parts[-1])
        subdomains = max(0, len(domain_parts) - 2)
    else:
        tld_length = 0
        subdomains = 0

    # Obfuscation detection
    encoded_parts = re.findall(
        r"%[0-9a-fA-F]{2}", url
    )

    obfuscated_count = len(encoded_parts)
    has_obfuscation = int(obfuscated_count > 0)

    obfuscation_ratio = (
        obfuscated_count / url_length
        if url_length else 0
    )

    # Character statistics
    letters = sum(char.isalpha() for char in url)
    digits = sum(char.isdigit() for char in url)

    letter_ratio = (
        letters / url_length if url_length else 0
    )

    digit_ratio = (
        digits / url_length if url_length else 0
    )

    # Special character statistics
    equals_count = url.count("=")
    question_count = url.count("?")
    ampersand_count = url.count("&")

    special_count = sum(
        not char.isalnum() and char not in ":/?&=#%"
        for char in url
    )

    special_ratio = (
        special_count / url_length
        if url_length else 0
    )

    # HTTPS detection
    is_https = int(parsed.scheme.lower() == "https")

    return {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": subdomains,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": obfuscated_count,
        "ObfuscationRatio": obfuscation_ratio,
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letter_ratio,
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": digit_ratio,
        "NoOfEqualsInURL": equals_count,
        "NoOfQMarkInURL": question_count,
        "NoOfAmpersandInURL": ampersand_count,
        "NoOfOtherSpecialCharsInURL": special_count,
        "SpacialCharRatioInURL": special_ratio,
        "IsHTTPS": is_https
    }
