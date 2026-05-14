import re
import math
from urllib.parse import urlparse, parse_qs
import tldextract

# Use bundled TLD list — disable network fetch to prevent hanging on startup
try:
    _tld = tldextract.TLDExtract(update=False)  # type: ignore[unexpected-keyword]
except Exception:
    _tld = tldextract.extract  # fallback: standard extract (cached after 1st call)



class PhishingFeatureExtractor:
    """
    Extracts 25+ URL-based features for phishing detection.
    No live HTTP requests are made here — fast and reliable for training.
    """

    # Known URL shorteners
    SHORTENER_DOMAINS = {
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
        'buff.ly', 'adf.ly', 'tiny.cc', 'rb.gy', 'cutt.ly', 'shorturl.at'
    }

    # Suspicious TLDs commonly used in phishing
    SUSPICIOUS_TLDS = {
        'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'club', 'work',
        'date', 'racing', 'win', 'bid', 'stream', 'download', 'click',
        'review', 'country', 'kim', 'men', 'party', 'science', 'trade',
        'accountant', 'loan', 'online', 'site', 'tech'
    }

    # Phishing keyword patterns
    SUSPICIOUS_WORDS = [
        'login', 'signin', 'verify', 'secure', 'account', 'update',
        'confirm', 'banking', 'password', 'credential', 'wallet',
        'suspend', 'unusual', 'reward', 'prize', 'winner', 'claim',
        'free', 'lucky', 'voucher', 'bonus', 'cashback', 'refund',
        'invoice', 'payment', 'billing', 'alert', 'warning', 'notice',
        'expire', 'renew', 'upgrade', 'validation', 'authenticate',
        # Malaysian-specific phishing words
        'bantuan', 'permohonan', 'semakan', 'daftar', 'saman',
        'kwsp', 'lhdn', 'pdrm', 'mysejahtera', 'putrajaya',
        'ewallet', 'tng', 'boost', 'grabpay', 'shopee', 'lazada'
    ]

    # Known brand names often spoofed
    BRAND_NAMES = [
        'paypal', 'google', 'facebook', 'apple', 'microsoft', 'amazon',
        'netflix', 'spotify', 'instagram', 'twitter', 'whatsapp',
        # Malaysian brands
        'maybank', 'cimb', 'rhb', 'hongleong', 'publicbank', 'ambank',
        'affin', 'bsn', 'agro', 'rakyat', 'muamalat',
        'petronas', 'telekom', 'maxis', 'celcom', 'digi', 'unifi',
        'shopeepay', 'touchngo', 'grabpay', 'boost'
    ]

    def decode_punycode(self, url):
        """Decodes spoofed international characters (e.g. xn-- domains)"""
        try:
            return url.encode('utf-8').decode('idna')
        except Exception:
            return url

    def extract_features(self, url):
        """
        Turns a URL string into a dictionary of 25+ numeric features.
        No HTTP requests — pure string/regex analysis.
        """
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url

        clean_url = self.decode_punycode(url)

        parsed = urlparse(clean_url)
        extracted = _tld(clean_url)

        domain = extracted.domain.lower()
        subdomain = extracted.subdomain.lower()
        suffix = extracted.suffix.lower()
        full_domain = parsed.netloc.lower()
        path = parsed.path.lower()
        query = parsed.query.lower()

        features = {}

        # ── A. LENGTH FEATURES ──────────────────────────────────────────
        features['url_length'] = len(clean_url)
        features['domain_length'] = len(full_domain)
        features['path_length'] = len(path)

        # ── B. SYMBOL COUNT FEATURES ────────────────────────────────────
        features['count_dots'] = clean_url.count('.')
        features['count_hyphens'] = clean_url.count('-')
        features['count_at'] = clean_url.count('@')
        features['count_slashes'] = clean_url.count('/')
        features['count_digits'] = sum(c.isdigit() for c in clean_url)
        features['count_underscores'] = clean_url.count('_')
        features['count_special_chars'] = sum(
            1 for c in clean_url if c in '%=?&;~!'
        )
        features['count_params'] = len(parse_qs(parsed.query))

        # ── C. SUBDOMAIN FEATURES ───────────────────────────────────────
        features['count_subdomains'] = (
            len(subdomain.split('.')) if subdomain else 0
        )

        # ── D. SUSPICIOUS CHECKS ────────────────────────────────────────
        # IP address instead of domain name
        ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
        features['uses_ip_address'] = (
            1 if re.match(ip_pattern, full_domain.split(':')[0]) else 0
        )

        # HTTPS
        features['is_https'] = 1 if clean_url.startswith('https') else 0

        # Non-standard port
        features['has_port'] = 1 if parsed.port and parsed.port not in (80, 443) else 0

        # URL shortener
        features['is_shortened'] = (
            1 if full_domain in self.SHORTENER_DOMAINS else 0
        )

        # URL encoding abuse (e.g. %20, %3D)
        features['has_encoded_chars'] = (
            1 if re.search(r'%[0-9a-fA-F]{2}', clean_url) else 0
        )

        # Double slash in path (//redirect trick)
        features['has_double_slash'] = (
            1 if '//' in path else 0
        )

        # Redirect parameter in query
        features['has_redirect_param'] = (
            1 if re.search(r'(redirect|url|link|goto|return)=', query) else 0
        )

        # Suspicious TLD
        tld_parts = suffix.split('.')
        final_tld = tld_parts[-1] if tld_parts else ''
        features['tld_is_suspicious'] = (
            1 if final_tld in self.SUSPICIOUS_TLDS else 0
        )

        # Suspicious keywords anywhere in URL
        url_lower = clean_url.lower()
        features['has_suspicious_words'] = (
            1 if any(w in url_lower for w in self.SUSPICIOUS_WORDS) else 0
        )

        # Brand name in subdomain (e.g. paypal.evil.com)
        features['has_brand_in_subdomain'] = (
            1 if subdomain and any(b in subdomain for b in self.BRAND_NAMES) else 0
        )

        # Brand name in path (e.g. evil.com/paypal-login)
        features['has_brand_in_path'] = (
            1 if any(b in path for b in self.BRAND_NAMES) else 0
        )

        # ── E. MALAYSIAN CONTEXT FEATURES ───────────────────────────────
        # Legitimate Malaysian government/institutional TLDs
        features['is_gov_my'] = 1 if suffix == 'gov.my' else 0
        features['is_edu_my'] = 1 if suffix == 'edu.my' else 0
        features['is_com_my'] = 1 if suffix == 'com.my' else 0

        # ── F. ADVANCED STATISTICAL FEATURES ───────────────────────────
        # Shannon entropy — random phishing strings produce high entropy
        def _entropy(s):
            if not s:
                return 0.0
            freq = {}
            for c in s:
                freq[c] = freq.get(c, 0) + 1
            length = len(s)
            return -sum(
                (count / length) * math.log2(count / length)
                for count in freq.values()
            )

        features['url_entropy'] = round(_entropy(clean_url), 4)
        features['domain_entropy'] = round(_entropy(full_domain), 4)

        # Digit-to-letter ratio (phishing URLs stuff digits)
        letter_count = sum(c.isalpha() for c in clean_url)
        digit_count = features['count_digits']
        features['digit_letter_ratio'] = round(
            digit_count / (letter_count + 1), 4
        )

        # Vowel-to-consonant ratio in domain (gibberish = phishing)
        vowels = sum(1 for c in domain if c in 'aeiou')
        consonants = sum(1 for c in domain if c.isalpha() and c not in 'aeiou')
        features['domain_vowel_ratio'] = round(
            vowels / (consonants + 1), 4
        )

        # Does the domain name contain digits? (rare for legit brands)
        features['domain_has_digits'] = (
            1 if any(c.isdigit() for c in domain) else 0
        )

        # ── G. PATH & STRUCTURE FEATURES ───────────────────────────────
        # Path depth — phishing hides deep (/login/verify/secure/bank)
        features['path_depth'] = path.strip('/').count('/') + 1 if path.strip('/') else 0

        # Suspicious file extensions in path
        SUSPICIOUS_EXTENSIONS = {'.php', '.html', '.htm', '.exe', '.scr', '.zip', '.apk', '.js'}
        features['has_suspicious_extension'] = (
            1 if any(path.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS) else 0
        )

        # Count how many suspicious keywords appear (not just binary 0/1)
        features['suspicious_word_count'] = sum(
            1 for w in self.SUSPICIOUS_WORDS if w in url_lower
        )

        # Count how many brand names appear in the URL
        features['brand_mention_count'] = sum(
            1 for b in self.BRAND_NAMES if b in url_lower
        )

        # ── H. FREE/DISPOSABLE TLD DETECTION ───────────────────────────
        # Free TLDs heavily abused by phishing campaigns
        FREE_TLDS = {
            'tk', 'ml', 'ga', 'cf', 'gq',     # Freenom TLDs
            'pages.dev', 'workers.dev',          # Cloudflare free hosting
            'web.app', 'firebaseapp',            # Firebase free hosting
            'vercel.app', 'netlify.app',         # Free hosting platforms
            'herokuapp.com', 'onrender.com',
            'weebly.com', 'wixsite.com', 'webflow.io',
            'github.io', 'blogspot.com',
            'zeabur.app', 'replit.dev',
        }
        features['is_free_hosting'] = (
            1 if suffix in FREE_TLDS
            or f"{domain}.{suffix}" in FREE_TLDS
            else 0
        )

        return features