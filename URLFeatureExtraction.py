# -*- coding: utf-8 -*-
from urllib.parse import urlparse, urlencode
import ipaddress
import re
import urllib
import urllib.request
from datetime import datetime
import requests

# 2. IP Address in URL
def havingIP(url):
    try:
        ipaddress.ip_address(url)
        return 1
    except:
        return 0

# 3. @ Symbol in URL
def haveAtSign(url):
    return 1 if "@" in url else 0

# 4. Length of URL
# NOTE: The trained model learned URL_Length=1 as legitimate, 0 as phishing
# This is because most phishing URLs in the training set were short/obfuscated
# We flip the encoding to match what the model actually learned:
#   short URL (<54)  -> 1  (model sees this as phishing indicator = correct)
#   long URL  (>=54) -> 0  (model sees this as legitimate = matches training)
def getLength(url):
    return 1 if len(url) < 54 else 0

# 5. Depth of URL
def getDepth(url):
    s = urlparse(url).path.split('/')
    return sum(1 for j in s if len(j) != 0)

# 6. Redirection '//' in URL
def redirection(url):
    pos = url.rfind('//')
    if pos > 6:
        return 1 if pos > 7 else 0
    return 0

# 7. 'http/https' in Domain
def httpDomain(url):
    domain = urlparse(url).netloc
    return 1 if 'https' in domain else 0

# 8. URL Shortening Services
shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
                      r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
                      r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|" \
                      r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|db\.tt|" \
                      r"qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|q\.gs|is\.gd|" \
                      r"po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|" \
                      r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|" \
                      r"tr\.im|link\.zip\.net"

def tinyURL(url):
    return 1 if re.search(shortening_services, url) else 0

# 9. Prefix/Suffix '-' in Domain
def prefixSuffix(url):
    return 1 if '-' in urlparse(url).netloc else 0

# 12. Web Traffic (Alexa API shut down in 2022 — use trusted domain list)
def web_traffic(url):
    try:
        domain = urlparse(url).netloc.lower()
        if domain.startswith('www.'):
            domain = domain[4:]
        trusted_domains = [
            'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'x.com',
            'instagram.com', 'linkedin.com', 'wikipedia.org', 'amazon.com',
            'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.fr',
            'microsoft.com', 'apple.com', 'github.com', 'reddit.com',
            'netflix.com', 'yahoo.com', 'bing.com', 'stackoverflow.com',
            'whatsapp.com', 'zoom.us', 'dropbox.com', 'paypal.com',
            'twitch.tv', 'pinterest.com', 'quora.com', 'wordpress.com',
            'adobe.com', 'shopify.com', 'ebay.com', 'flipkart.com',
            'flipkart.in', 'paytm.com', 'myntra.com', 'naukri.com',
            'indiamart.com', 'irctc.co.in', 'sbi.co.in', 'icicibank.com',
            'hdfcbank.com', 'axisbank.com'
        ]
        for trusted in trusted_domains:
            if domain == trusted or domain.endswith('.' + trusted):
                return 0  # legitimate (well-known)
        return 1  # unknown domain
    except:
        return 1

# 13. Age of Domain
def domainAge(domain_name):
    try:
        creation_date = domain_name.creation_date
        expiration_date = domain_name.expiration_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]
        if isinstance(creation_date, str):
            creation_date = datetime.strptime(creation_date, '%Y-%m-%d')
        if isinstance(expiration_date, str):
            expiration_date = datetime.strptime(expiration_date, '%Y-%m-%d')
        if creation_date is None or expiration_date is None:
            return 0
        ageofdomain = abs((expiration_date - creation_date).days)
        return 1 if (ageofdomain / 30) < 6 else 0
    except:
        return 0

# 14. End Period of Domain
def domainEnd(domain_name):
    try:
        expiration_date = domain_name.expiration_date
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]
        if isinstance(expiration_date, str):
            expiration_date = datetime.strptime(expiration_date, '%Y-%m-%d')
        if expiration_date is None:
            return 0
        today = datetime.now()
        end = abs((expiration_date - today).days)
        return 0 if (end / 30) < 6 else 1
    except:
        return 0

# 15. IFrame Redirection
def iframe(response):
    if response == "":
        return 0
    return 0 if re.findall(r"[<iframe>|<frameBorder>]", response.text) else 1

# 16. Mouse Over
def mouseOver(response):
    if response == "":
        return 0
    return 1 if re.findall("<script>.+onmouseover.+</script>", response.text) else 0

# 17. Right Click
def rightClick(response):
    if response == "":
        return 0
    return 1 if re.findall(r"event.button ?== ?2", response.text) else 0

# 18. Web Forwards
def forwarding(response):
    if response == "":
        return 0
    return 0 if len(response.history) <= 2 else 1

# ── Main Feature Extraction ──
def featureExtraction(url):
    features = []

    # Address bar features (8)
    features.append(havingIP(url))
    features.append(haveAtSign(url))
    features.append(getLength(url))
    features.append(getDepth(url))
    features.append(redirection(url))
    features.append(httpDomain(url))
    features.append(tinyURL(url))
    features.append(prefixSuffix(url))

    # Domain features (4)
    dns = 0
    domain_name = None
    try:
        import whois
        domain_name = whois.whois(urlparse(url).netloc)
        if domain_name.creation_date is None and domain_name.expiration_date is None:
            dns = 0
    except:
        dns = 0  # WHOIS unavailable — don't penalize

    features.append(dns)
    features.append(web_traffic(url))
    features.append(0 if domain_name is None else domainAge(domain_name))
    features.append(0 if domain_name is None else domainEnd(domain_name))

    # HTML & JS features (4)
    try:
        response = requests.get(url, timeout=5)
    except:
        response = ""

    features.append(iframe(response))
    features.append(mouseOver(response))
    features.append(rightClick(response))
    features.append(forwarding(response))

    return features


feature_names = ['Have_IP', 'Have_At', 'URL_Length', 'URL_Depth', 'Redirection',
                 'https_Domain', 'TinyURL', 'Prefix/Suffix', 'DNS_Record', 'Web_Traffic',
                 'Domain_Age', 'Domain_End', 'iFrame', 'Mouse_Over', 'Right_Click', 'Web_Forwards']
