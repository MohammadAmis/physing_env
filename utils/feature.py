# feature.py
import ipaddress
import re
import urllib.request
from bs4 import BeautifulSoup
import socket
import requests
from googlesearch import search
import whois
from datetime import date

class FeatureExtraction:
    def __init__(self, url):
        self.url = url
        self.domain = ""
        self.whois_response = None
        self.urlparse = None
        self.response = None
        self.soup = None
        self.features = []

        # Parse URL
        try:
            self.urlparse = urlparse(url)
            self.domain = self.urlparse.netloc
        except Exception:
            self.urlparse = None

        # Make HTTP request and parse HTML
        try:
            self.response = requests.get(url, timeout=5)
            self.soup = BeautifulSoup(self.response.text, 'html.parser')
        except Exception:
            self.response = None
            self.soup = None

        # WHOIS lookup
        try:
            if self.domain:
                self.whois_response = whois.whois(self.domain)
        except Exception:
            self.whois_response = None

        # Extract all features
        self.features = [
            self.UsingIp(),
            self.longUrl(),
            self.shortUrl(),
            self.symbol(),
            self.redirecting(),
            self.prefixSuffix(),
            self.SubDomains(),
            self.HTTPS(),
            self.DomainRegLen(),
            self.Favicon(),
            self.NonStdPort(),
            self.HTTPSDomainURL(),
            self.RequestURL(),
            self.AnchorURL(),
            self.LinksInScriptTags(),
            self.ServerFormHandler(),
            self.InfoEmail(),
            self.AbnormalURL(),
            self.WebsiteForwarding(),
            self.StatusBarCust(),
            self.DisableRightClick(),
            self.UsingPopupWindow(),
            self.IframeRedirection(),
            self.AgeofDomain(),
            self.DNSRecording(),
            self.WebsiteTraffic(),
            self.PageRank(),
            self.GoogleIndex(),
            self.LinksPointingToPage(),
            self.StatsReport()
        ]

    # ---------------- Feature Methods ---------------- #
    
    def UsingIp(self):
        try:
            ipaddress.ip_address(self.url)
            return -1
        except Exception:
            return 1

    def longUrl(self):
        if len(self.url) < 54: return 1
        if 54 <= len(self.url) <= 75: return 0
        return -1

    def shortUrl(self):
        short_domains = r'bit\.ly|goo\.gl|shorte\.st|tinyurl|t\.co|ow\.ly|is\.gd|cli\.gs'
        return -1 if re.search(short_domains, self.url) else 1

    def symbol(self):
        return -1 if '@' in self.url else 1

    def redirecting(self):
        return -1 if self.url.rfind('//') > 6 else 1

    def prefixSuffix(self):
        return -1 if '-' in self.domain else 1

    def SubDomains(self):
        dot_count = self.url.count('.')
        if dot_count == 1: return 1
        if dot_count == 2: return 0
        return -1

    def HTTPS(self):
        try:
            return 1 if self.urlparse and self.urlparse.scheme == 'https' else -1
        except Exception:
            return -1

    def DomainRegLen(self):
        try:
            if not self.whois_response: return -1
            creation_date = self.whois_response.creation_date
            expiration_date = self.whois_response.expiration_date
            if isinstance(creation_date, list): creation_date = creation_date[0]
            if isinstance(expiration_date, list): expiration_date = expiration_date[0]
            age_months = (expiration_date.year - creation_date.year) * 12 + (expiration_date.month - creation_date.month)
            return 1 if age_months >= 12 else -1
        except Exception:
            return -1

    def Favicon(self):
        try:
            if not self.soup: return -1
            for link in self.soup.find_all('link', href=True):
                if self.url in link['href'] or self.domain in link['href'] or link['href'].count('.') == 1:
                    return 1
            return -1
        except Exception:
            return -1

    def NonStdPort(self):
        return -1 if ':' in self.domain else 1

    def HTTPSDomainURL(self):
        return -1 if 'https' in self.domain else 1

    def RequestURL(self):
        try:
            if not self.soup: return -1
            success, total = 0, 0
            for tag in self.soup.find_all(['img', 'audio', 'embed', 'iframe'], src=True):
                total += 1
                if self.url in tag['src'] or self.domain in tag['src'] or tag['src'].count('.') == 1:
                    success += 1
            percentage = (success / total) * 100 if total > 0 else 0
            if percentage < 22: return 1
            if percentage < 61: return 0
            return -1
        except Exception:
            return -1

    def AnchorURL(self):
        try:
            if not self.soup: return -1
            unsafe, total = 0, 0
            for a in self.soup.find_all('a', href=True):
                total += 1
                href = a['href'].lower()
                if "#" in href or "javascript" in href or "mailto" in href or not (self.url in href or self.domain in href):
                    unsafe += 1
            percentage = (unsafe / total) * 100 if total > 0 else 0
            if percentage < 31: return 1
            if percentage < 67: return 0
            return -1
        except Exception:
            return -1

    def LinksInScriptTags(self):
        try:
            if not self.soup: return -1
            success, total = 0, 0
            for tag in self.soup.find_all(['link', 'script'], href=True, src=True):
                total += 1
                src_or_href = tag.get('src') or tag.get('href')
                if self.url in src_or_href or self.domain in src_or_href or src_or_href.count('.') == 1:
                    success += 1
            percentage = (success / total) * 100 if total > 0 else 0
            if percentage < 17: return 1
            if percentage < 81: return 0
            return -1
        except Exception:
            return -1

    def ServerFormHandler(self):
        try:
            if not self.soup: return -1
            forms = self.soup.find_all('form', action=True)
            if not forms: return 1
            for form in forms:
                action = form['action']
                if action in ["", "about:blank"]: return -1
                elif self.url not in action and self.domain not in action: return 0
            return 1
        except Exception:
            return -1

    def InfoEmail(self):
        try:
            if not self.soup: return -1
            return -1 if re.search(r"mailto:?", self.soup.text, re.I) else 1
        except Exception:
            return -1

    def AbnormalURL(self):
        try:
            if self.response and self.whois_response:
                return -1 if self.response.text != str(self.whois_response) else 1
            return -1
        except Exception:
            return -1

    def WebsiteForwarding(self):
        try:
            if not self.response: return -1
            if len(self.response.history) <= 1: return 1
            if len(self.response.history) <= 4: return 0
            return -1
        except Exception:
            return -1

    def StatusBarCust(self):
        try:
            return 1 if re.search(r"<script>.+onmouseover.+</script>", self.response.text, re.I) else -1
        except Exception:
            return -1

    def DisableRightClick(self):
        try:
            return 1 if re.search(r"event.button ?== ?2", self.response.text, re.I) else -1
        except Exception:
            return -1

    def UsingPopupWindow(self):
        try:
            return 1 if re.search(r"alert\(", self.response.text, re.I) else -1
        except Exception:
            return -1

    def IframeRedirection(self):
        try:
            return 1 if re.search(r"<iframe>|<frameBorder>", self.response.text, re.I) else -1
        except Exception:
            return -1

    def AgeofDomain(self):
        try:
            if not self.whois_response: return -1
            creation_date = self.whois_response.creation_date
            if isinstance(creation_date, list): creation_date = creation_date[0]
            age_months = (date.today().year - creation_date.year) * 12 + (date.today().month - creation_date.month)
            return 1 if age_months >= 6 else -1
        except Exception:
            return -1

    def DNSRecording(self):
        return self.AgeofDomain()  # Same logic as AgeofDomain

    def WebsiteTraffic(self):
        try:
            rank_xml = urllib.request.urlopen(f"http://data.alexa.com/data?cli=10&dat=s&url={self.url}").read()
            rank = BeautifulSoup(rank_xml, "xml").find("REACH")['RANK']
            return 1 if int(rank) < 100000 else 0
        except Exception:
            return -1

    def PageRank(self):
        try:
            response = requests.post("https://www.checkpagerank.net/index.php", {"name": self.domain})
            rank_match = re.search(r"Global Rank: (\d+)", response.text)
            if rank_match:
                global_rank = int(rank_match.group(1))
                return 1 if 0 < global_rank < 100000 else -1
            return -1
        except Exception:
            return -1

    def GoogleIndex(self):
        try:
            results = list(search(self.url, num_results=5))
            return 1 if results else -1
        except Exception:
            return 1

    def LinksPointingToPage(self):
        try:
            if not self.response: return -1
            number_of_links = len(re.findall(r"<a href=", self.response.text))
            if number_of_links == 0: return 1
            if number_of_links <= 2: return 0
            return -1
        except Exception:
            return -1

    def StatsReport(self):
        try:
            url_match = re.search(
                r'at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly', self.url)
            ip_address = socket.gethostbyname(self.domain)
            ip_match = re.search(r'146\.112\.61\.108|213\.174\.157\.151|121\.50\.168\.88|192\.185\.217\.116', ip_address)
            if url_match or ip_match:
                return -1
            return 1
        except Exception:
            return 1

    def getFeaturesList(self):
        return self.features
