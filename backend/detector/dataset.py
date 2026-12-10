"""
PhishGuard AI - Training Dataset & Ground Truth Corpus
Contains curated legitimate domains and realistic phishing URL patterns across threat vectors.
"""

from typing import List, Tuple

# Curated high-reputation legitimate websites across diverse domains
LEGITIMATE_URLS = [
    # Search & Cloud
    "https://www.google.com",
    "https://www.google.co.in/search?q=cybersecurity",
    "https://cloud.google.com/docs",
    "https://www.bing.com",
    "https://duckduckgo.com",
    "https://aws.amazon.com/console",
    "https://azure.microsoft.com/en-us",
    "https://www.cloudflare.com/learning",

    # Tech & Dev
    "https://github.com/torvalds/linux",
    "https://github.com/microsoft/vscode",
    "https://gitlab.com/explore",
    "https://stackoverflow.com/questions/tagged/python",
    "https://pypi.org/project/scikit-learn",
    "https://developer.mozilla.org/en-US/docs/Web",
    "https://www.python.org/downloads",
    "https://nodejs.org/en/about",
    "https://hub.docker.com",
    "https://kubernetes.io/docs/home",
    "https://apache.org",
    "https://kernel.org",

    # E-Commerce & Retail
    "https://www.amazon.com/gp/goldbox",
    "https://www.amazon.co.uk",
    "https://www.ebay.com/b/Electronics/bn_70002599",
    "https://www.walmart.com",
    "https://www.target.com",
    "https://www.bestbuy.com",
    "https://www.apple.com/shop/buy-iphone",
    "https://store.steampowered.com",

    # Social & Media
    "https://www.wikipedia.org",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.linkedin.com/feed",
    "https://www.reddit.com/r/netsec",
    "https://twitter.com/explore",
    "https://www.instagram.com",
    "https://www.pinterest.com",
    "https://www.netflix.com/browse",
    "https://open.spotify.com",

    # News & Knowledge
    "https://www.bbc.com/news",
    "https://www.nytimes.com",
    "https://www.theguardian.com/world",
    "https://www.cnn.com",
    "https://news.ycombinator.com",
    "https://techcrunch.com",
    "https://arstechnica.com/security",
    "https://www.wired.com",
    "https://www.reuters.com",
    "https://www.bloomberg.com",

    # Banking & FinTech (Official Portals)
    "https://www.paypal.com/us/home",
    "https://www.chase.com",
    "https://www.bankofamerica.com",
    "https://www.wellsfargo.com",
    "https://www.citigroup.com",
    "https://www.capitalone.com",
    "https://stripe.com/docs",
    "https://www.schwab.com",
    "https://www.fidelity.com",
    "https://revolut.com",

    # Educational & Gov
    "https://www.harvard.edu",
    "https://www.mit.edu",
    "https://www.stanford.edu",
    "https://www.ox.ac.uk",
    "https://www.nasa.gov",
    "https://www.cisa.gov/cybersecurity",
    "https://www.nist.gov"
]

# Curated phishing URLs modeling modern evasion and credential harvest tactics
PHISHING_URLS = [
    # Typosquatting & Homoglyphs
    "http://www.paypa1.com/cgi-bin/webscr?cmd=_login-run",
    "http://arnazon-orders-confirmation.com/verify-account",
    "http://micros0ft-support-alert.xyz/renew-license",
    "http://goog1e-security-check.top/recovery",
    "http://netf1ix-billing-update.club/signin",
    "http://appleid-apple-support.icu/auth/login",
    "http://faceb00k-security-center.buzz/checkpoint",
    "http://chase-bank-verify.rest/online/auth",
    "http://we11sfargo-protect.work/verification",
    "http://bofa-customer-service.loan/account-locked",

    # Brand in Subdomain / Long Nested Subdomain Spoofing
    "http://paypal.com.account-update.secureserver.xyz/webscr/login.php",
    "http://apple.com.id-verify.support-portal.top/cgi/login",
    "http://accounts.google.com.signin.service-auth.buzz/oauth2",
    "http://netflix.com.profile-update.manage-billing.cfd/user",
    "http://chase.com.secure-banking.auth-system.icu/logon",
    "http://microsoft.com.online-security.auth-alert.top/office365",
    "http://amazon.com.order-update.track-shipment.work/ap/signin",
    "http://bankofamerica.com.signon.verify-profile.rest/portal",
    "http://instagram.com.copyright-infringement.appeal-form.buzz/verify",
    "http://dhl.com.package-delivery.parcel-tracking.xyz/claim",

    # IP Address as Host
    "http://192.168.1.100/paypal/login.php",
    "http://45.142.214.12/secure-banking/signon.html",
    "http://185.220.101.5/appleid/verify-billing.php",
    "http://91.240.118.172:8080/netflix/account",
    "http://194.26.29.112/office365/login.aspx",
    "http://103.151.125.4/binance-wallet/connect.html",
    "http://178.62.204.88:8443/chase-online/index.htm",

    # Credential Harvesting Keywords & Hex Obfuscation
    "http://secure-update-account-verification-portal.xyz/billing/login",
    "http://login-authorize-password-reset-confirm.buzz/support",
    "http://verification-suspended-account-restore.top/service",
    "http://identity-protection-warning-action-required.club/id/login",
    "http://banking-portal-secure-credential-update.loan/auth",
    "http://wallet-connect-seed-phrase-validation.cfd/import",
    "http://free-gift-card-claim-reward-bonus.buzz/win",
    "http://customer-support-desk-ticket-resolve.xyz/help/form",

    # HTTPS Token / Double Slash Redirect Tricks
    "http://https-paypal-com-webscr.xyz/signin",
    "http://https-chase-banking-secure.top/auth/verify",
    "http://update-info.com//www.paypal.com/webscr/login",
    "http://portal-auth.com@secure-paypal-login.xyz/index",
    "http://target-store-bonus.xyz/item?ref=https://amazon.com"
]


def get_training_corpus() -> Tuple[List[str], List[int]]:
    """
    Returns (urls, labels) where:
    0 = Benign / Legitimate
    1 = Malicious / Phishing
    """
    urls = []
    labels = []

    for u in LEGITIMATE_URLS:
        urls.append(u)
        labels.append(0)

    for u in PHISHING_URLS:
        urls.append(u)
        labels.append(1)

    return urls, labels
