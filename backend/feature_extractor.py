from urllib.parse import urlparse, urljoin
from datetime import datetime
import re
import socket
import ipaddress

try:
    import requests
except ImportError:
    requests = None

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

try:
    import whois
except ImportError:
    whois = None


# ============================================================
# SETTINGS
# ============================================================

REQUEST_TIMEOUT = 5

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0 Safari/537.36"
)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def is_ip_address(hostname):

    try:
        ipaddress.ip_address(hostname)
        return True

    except ValueError:
        return False


def get_base_domain(hostname):

    hostname = hostname.lower().strip(".")

    if hostname.startswith("www."):
        hostname = hostname[4:]

    parts = hostname.split(".")

    if len(parts) >= 2:
        return ".".join(parts[-2:])

    return hostname


def same_domain(url1, url2):

    try:

        host1 = urlparse(url1).hostname or ""
        host2 = urlparse(url2).hostname or ""

        return get_base_domain(host1) == get_base_domain(host2)

    except Exception:
        return False


def safe_datetime(value):

    if isinstance(value, list):

        if len(value) == 0:
            return None

        value = value[0]

    if value is None:
        return None

    if getattr(value, "tzinfo", None):
        value = value.replace(tzinfo=None)

    return value


# ============================================================
# DOWNLOAD WEBPAGE
# ============================================================

def fetch_page(url):

    if requests is None:
        return None, None, [], None

    try:

        headers = {
            "User-Agent": USER_AGENT
        }

        response = requests.get(
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True
        )

        final_url = response.url

        redirect_history = response.history

        html = response.text

        return response, final_url, redirect_history, html

    except Exception:

        return None, None, [], None


# ============================================================
# WHOIS LOOKUP
# ============================================================

def get_whois_information(hostname):

    creation_date = None
    expiration_date = None

    if whois is None:
        return creation_date, expiration_date

    if not hostname:
        return creation_date, expiration_date

    if is_ip_address(hostname):
        return creation_date, expiration_date

    try:

        information = whois.whois(hostname)

        creation_date = safe_datetime(
            information.creation_date
        )

        expiration_date = safe_datetime(
            information.expiration_date
        )

    except Exception:

        pass

    return creation_date, expiration_date


# ============================================================
# MAIN FEATURE EXTRACTOR
# ============================================================

def extract_features(url):

    features = []

    # ========================================================
    # CLEAN URL
    # ========================================================

    url = normalize_url(url)

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    hostname_lower = hostname.lower()

    base_domain = get_base_domain(hostname)


    # ========================================================
    # DOWNLOAD PAGE
    # ========================================================

    response, final_url, redirect_history, html = fetch_page(url)

    soup = None

    if html and BeautifulSoup is not None:

        try:

            soup = BeautifulSoup(
                html,
                "html.parser"
            )

        except Exception:

            soup = None


    # ========================================================
    # WHOIS
    # ========================================================

    creation_date, expiration_date = (
        get_whois_information(hostname)
    )


    # ========================================================
    # 1. having_IP_Address
    # ========================================================

    if is_ip_address(hostname):

        having_ip = -1

    else:

        having_ip = 1

    features.append(having_ip)


    # ========================================================
    # 2. URLURL_Length
    # ========================================================

    url_length_number = len(url)

    if url_length_number < 54:

        url_length = 1

    elif url_length_number <= 75:

        url_length = 0

    else:

        url_length = -1

    features.append(url_length)


    # ========================================================
    # 3. Shortining_Service
    # ========================================================

    shortening_services = [

        "bit.ly",
        "goo.gl",
        "tinyurl.com",
        "ow.ly",
        "t.co",
        "bit.do",
        "shorte.st",
        "go2l.ink",
        "x.co",
        "adf.ly",
        "is.gd",
        "buff.ly",
        "bc.vc",
        "soo.gd",
        "s2r.co",
        "clicky.me",
        "budurl.com",
        "tiny.cc",
        "rb.gy",
        "cutt.ly"

    ]

    if any(
        service in hostname_lower
        for service in shortening_services
    ):

        shortening = -1

    else:

        shortening = 1

    features.append(shortening)


    # ========================================================
    # 4. having_At_Symbol
    # ========================================================

    if "@" in url:

        at_symbol = -1

    else:

        at_symbol = 1

    features.append(at_symbol)


    # ========================================================
    # 5. double_slash_redirecting
    # ========================================================

    url_without_protocol = url.split(
        "://",
        1
    )[-1]

    if "//" in url_without_protocol:

        double_slash = -1

    else:

        double_slash = 1

    features.append(double_slash)


    # ========================================================
    # 6. Prefix_Suffix
    # ========================================================

    if "-" in hostname:

        prefix_suffix = -1

    else:

        prefix_suffix = 1

    features.append(prefix_suffix)


    # ========================================================
    # 7. having_Sub_Domain
    # ========================================================

    clean_domain = hostname_lower

    if clean_domain.startswith("www."):

        clean_domain = clean_domain[4:]

    dots = clean_domain.count(".")

    if dots == 1:

        sub_domain = 1

    elif dots == 2:

        sub_domain = 0

    else:

        sub_domain = -1

    features.append(sub_domain)


    # ========================================================
    # 8. SSLfinal_State
    # ========================================================

    if parsed.scheme.lower() == "https":

        ssl_state = 1

    else:

        ssl_state = -1

    features.append(ssl_state)


    # ========================================================
    # 9. Domain_registeration_length
    # ========================================================

    try:

        if creation_date and expiration_date:

            registration_days = (
                expiration_date -
                creation_date
            ).days

            if registration_days >= 365:

                registration_length = 1

            else:

                registration_length = -1

        else:

            registration_length = 0

    except Exception:

        registration_length = 0

    features.append(registration_length)


    # ========================================================
    # 10. Favicon
    # ========================================================

    favicon_feature = 0

    if soup is not None:

        try:

            favicon = soup.find(
                "link",
                rel=lambda value:
                value and "icon" in str(value).lower()
            )

            if favicon and favicon.get("href"):

                favicon_url = urljoin(
                    url,
                    favicon.get("href")
                )

                if same_domain(
                    url,
                    favicon_url
                ):

                    favicon_feature = 1

                else:

                    favicon_feature = -1

            else:

                favicon_feature = 1

        except Exception:

            favicon_feature = 0

    features.append(favicon_feature)


    # ========================================================
    # 11. port
    # ========================================================

    try:

        port_number = parsed.port

        if (
            port_number is None
            or port_number in (80, 443)
        ):

            port_feature = 1

        else:

            port_feature = -1

    except Exception:

        port_feature = -1

    features.append(port_feature)


    # ========================================================
    # 12. HTTPS_token
    # ========================================================

    if "https" in hostname_lower:

        https_token = -1

    else:

        https_token = 1

    features.append(https_token)


    # ========================================================
    # 13. Request_URL
    # ========================================================

    request_url_feature = 0

    if soup is not None:

        try:

            resources = []

            for tag in soup.find_all(
                ["img", "audio", "video", "source"]
            ):

                resource = tag.get("src")

                if resource:

                    resources.append(
                        urljoin(url, resource)
                    )

            if len(resources) > 0:

                external_resources = 0

                for resource in resources:

                    if not same_domain(
                        url,
                        resource
                    ):

                        external_resources += 1

                percentage = (
                    external_resources /
                    len(resources)
                ) * 100

                if percentage < 22:

                    request_url_feature = 1

                elif percentage <= 61:

                    request_url_feature = 0

                else:

                    request_url_feature = -1

            else:

                request_url_feature = 1

        except Exception:

            request_url_feature = 0

    features.append(request_url_feature)


    # ========================================================
    # 14. URL_of_Anchor
    # ========================================================

    anchor_feature = 0

    if soup is not None:

        try:

            anchors = soup.find_all(
                "a",
                href=True
            )

            if len(anchors) > 0:

                suspicious_anchors = 0

                for anchor in anchors:

                    href = anchor.get(
                        "href",
                        ""
                    ).strip()

                    href_lower = href.lower()

                    if (
                        href == ""
                        or href == "#"
                        or href_lower.startswith(
                            "javascript:"
                        )
                        or href_lower.startswith(
                            "mailto:"
                        )
                    ):

                        suspicious_anchors += 1

                    else:

                        full_anchor_url = urljoin(
                            url,
                            href
                        )

                        if not same_domain(
                            url,
                            full_anchor_url
                        ):

                            suspicious_anchors += 1

                percentage = (
                    suspicious_anchors /
                    len(anchors)
                ) * 100

                if percentage < 31:

                    anchor_feature = 1

                elif percentage <= 67:

                    anchor_feature = 0

                else:

                    anchor_feature = -1

            else:

                anchor_feature = 1

        except Exception:

            anchor_feature = 0

    features.append(anchor_feature)


    # ========================================================
    # 15. Links_in_tags
    # ========================================================

    links_tags_feature = 0

    if soup is not None:

        try:

            links = []

            for tag in soup.find_all(
                ["link", "script"]
            ):

                link = (
                    tag.get("href")
                    or tag.get("src")
                )

                if link:

                    links.append(
                        urljoin(url, link)
                    )

            if len(links) > 0:

                external = 0

                for link in links:

                    if not same_domain(
                        url,
                        link
                    ):

                        external += 1

                percentage = (
                    external /
                    len(links)
                ) * 100

                if percentage < 17:

                    links_tags_feature = 1

                elif percentage <= 81:

                    links_tags_feature = 0

                else:

                    links_tags_feature = -1

            else:

                links_tags_feature = 1

        except Exception:

            links_tags_feature = 0

    features.append(links_tags_feature)


    # ========================================================
    # 16. SFH
    # ========================================================

    sfh_feature = 1

    if soup is not None:

        try:

            forms = soup.find_all(
                "form"
            )

            for form in forms:

                action = form.get(
                    "action",
                    ""
                ).strip()

                action_lower = action.lower()

                if (
                    action == ""
                    or action_lower == "about:blank"
                ):

                    sfh_feature = -1
                    break

                action_url = urljoin(
                    url,
                    action
                )

                if not same_domain(
                    url,
                    action_url
                ):

                    sfh_feature = 0

        except Exception:

            sfh_feature = 0

    features.append(sfh_feature)


    # ========================================================
    # 17. Submitting_to_email
    # ========================================================

    submitting_email = 1

    page_text = ""

    if html:

        page_text = html.lower()

    if (
        "mailto:" in url.lower()
        or "mailto:" in page_text
    ):

        submitting_email = -1

    features.append(submitting_email)


    # ========================================================
    # 18. Abnormal_URL
    # ========================================================

    if hostname == "":

        abnormal_url = -1

    elif hostname_lower not in url.lower():

        abnormal_url = -1

    else:

        abnormal_url = 1

    features.append(abnormal_url)


    # ========================================================
    # 19. Redirect
    # ========================================================

    if response is None:

        redirect_feature = 0

    else:

        redirects = len(
            redirect_history
        )

        if redirects <= 1:

            redirect_feature = 1

        elif redirects <= 4:

            redirect_feature = 0

        else:

            redirect_feature = -1

    features.append(redirect_feature)


    # ========================================================
    # 20. on_mouseover
    # ========================================================

    if html is None:

        mouseover_feature = 0

    elif re.search(
        r"onmouseover\s*=",
        html,
        re.IGNORECASE
    ):

        mouseover_feature = -1

    else:

        mouseover_feature = 1

    features.append(mouseover_feature)


    # ========================================================
    # 21. RightClick
    # ========================================================

    if html is None:

        right_click_feature = 0

    elif re.search(
        r"(event\.button\s*==\s*2|contextmenu)",
        html,
        re.IGNORECASE
    ):

        right_click_feature = -1

    else:

        right_click_feature = 1

    features.append(right_click_feature)


    # ========================================================
    # 22. popUpWidnow
    # ========================================================

    if html is None:

        popup_feature = 0

    elif re.search(
        r"(window\.open\s*\(|alert\s*\()",
        html,
        re.IGNORECASE
    ):

        popup_feature = -1

    else:

        popup_feature = 1

    features.append(popup_feature)


    # ========================================================
    # 23. Iframe
    # ========================================================

    if soup is None:

        iframe_feature = 0

    else:

        try:

            iframe = soup.find(
                ["iframe", "frame"]
            )

            if iframe:

                iframe_feature = -1

            else:

                iframe_feature = 1

        except Exception:

            iframe_feature = 0

    features.append(iframe_feature)


    # ========================================================
    # 24. age_of_domain
    # ========================================================

    try:

        if creation_date:

            today = datetime.now()

            domain_age_days = (
                today -
                creation_date
            ).days

            if domain_age_days >= 180:

                domain_age = 1

            else:

                domain_age = -1

        else:

            domain_age = 0

    except Exception:

        domain_age = 0

    features.append(domain_age)


    # ========================================================
    # 25. DNSRecord
    # ========================================================

    try:

        socket.gethostbyname(
            hostname
        )

        dns_record = 1

    except Exception:

        dns_record = -1

    features.append(dns_record)


    # ========================================================
    # 26. web_traffic
    # ========================================================
    #
    # Proper traffic ranking requires an external service.
    # Neutral value when unavailable.
    #

    web_traffic = 0

    features.append(
        web_traffic
    )


    # ========================================================
    # 27. Page_Rank
    # ========================================================
    #
    # Google PageRank is not publicly available through
    # a normal free API, so use neutral.
    #

    page_rank = 0

    features.append(
        page_rank
    )


    # ========================================================
    # 28. Google_Index
    # ========================================================
    #
    # We avoid automatically querying Google because
    # automated requests can be blocked.
    #
    # If DNS and webpage both work, give a mild
    # legitimate signal. Otherwise neutral.
    #

    if (
        dns_record == 1
        and response is not None
    ):

        google_index = 1

    else:

        google_index = 0

    features.append(
        google_index
    )


    # ========================================================
    # 29. Links_pointing_to_page
    # ========================================================
    #
    # True backlinks require an external indexing service.
    # We can use visible links as a limited local estimate.
    #

    links_pointing_feature = 0

    if soup is not None:

        try:

            anchors = soup.find_all(
                "a",
                href=True
            )

            internal_links = 0

            for anchor in anchors:

                href = anchor.get(
                    "href",
                    ""
                )

                full_url = urljoin(
                    url,
                    href
                )

                if same_domain(
                    url,
                    full_url
                ):

                    internal_links += 1

            if internal_links >= 2:

                links_pointing_feature = 1

            elif internal_links == 1:

                links_pointing_feature = 0

            else:

                links_pointing_feature = -1

        except Exception:

            links_pointing_feature = 0

    features.append(
        links_pointing_feature
    )


    # ========================================================
    # 30. Statistical_report
    # ========================================================

    suspicious_words = [

        "paypal",
        "verify",
        "verification",
        "account",
        "login",
        "signin",
        "banking",
        "secure",
        "update",
        "confirm",
        "password",
        "credential",
        "wallet",
        "payment",
        "webscr",
        "ebayisapi"

    ]

    suspicious_score = 0

    url_lower = url.lower()


    # IP hostname
    if is_ip_address(
        hostname
    ):

        suspicious_score += 3


    # @ symbol
    if "@" in url:

        suspicious_score += 2


    # Hyphen
    if "-" in hostname:

        suspicious_score += 1


    # No HTTPS
    if parsed.scheme.lower() != "https":

        suspicious_score += 1


    # Long URL
    if len(url) > 75:

        suspicious_score += 1


    # Excessive subdomains
    if clean_domain.count(".") > 2:

        suspicious_score += 1


    # Suspicious keywords
    for word in suspicious_words:

        if word in url_lower:

            suspicious_score += 1


    # Suspicious port
    if port_feature == -1:

        suspicious_score += 2


    # No DNS
    if dns_record == -1:

        suspicious_score += 2


    if suspicious_score >= 3:

        statistical_report = -1

    else:

        statistical_report = 1

    features.append(
        statistical_report
    )


    # ========================================================
    # FINAL SAFETY CHECK
    # ========================================================

    if len(features) != 30:

        raise ValueError(
            "Feature extractor generated "
            f"{len(features)} features "
            "instead of 30."
        )

    return features


# ============================================================
# TEST FEATURE EXTRACTOR
# ============================================================

if __name__ == "__main__":

    print(
        "\n======================================"
    )

    print(
        " PHISHING FEATURE EXTRACTOR TEST"
    )

    print(
        "======================================"
    )


    test_urls = [

        "https://google.com",

        (
            "http://192.168.1.100/"
            "paypal-login@verify-account.example"
        )

    ]


    for test_url in test_urls:

        print(
            "\n--------------------------------------"
        )

        print("URL:")
        print(test_url)

        result = extract_features(
            test_url
        )

        print(
            "\nExtracted features:"
        )

        print(result)

        print(
            "\nNumber of features:"
        )

        print(
            len(result)
        )


    print(
        "\n======================================"
    )

    print(
        " TEST COMPLETE"
    )

    print(
        "======================================"
    )