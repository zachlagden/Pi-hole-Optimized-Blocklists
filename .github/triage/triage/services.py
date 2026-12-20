from dataclasses import dataclass

SIGN_IN_WORDS = frozenset({
    "login", "signin", "logon", "sso", "auth", "authenticate", "account", "accounts", "myaccount", "secure",
    "security", "verify", "verification", "validate", "confirm", "password", "recover", "recovery", "unlock",
    "portal", "console", "billing", "support", "alert", "update",
})
BANK_WORDS = SIGN_IN_WORDS | {"online", "banking", "onlinebanking", "ebanking", "card", "cards"}
CARRIER_WORDS = frozenset({
    "tracking", "track", "trace", "parcel", "parcels", "package", "delivery", "deliver", "redelivery",
    "redeliver", "reschedule", "shipment", "shipping", "customs", "fee", "fees",
})
CARRIER_SIGN_IN_WORDS = CARRIER_WORDS | SIGN_IN_WORDS
TAX_WORDS = SIGN_IN_WORDS | {"tax", "refund", "rebate", "gov", "licence", "license", "vehicle"}
AWS_REGION_WORDS = frozenset({"aws", "amazon", "amazonaws", "console", "signin", "login", "sso"})

CNAME_TARGET_SUFFIXES = (
    "akadns.net", "akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "cloudflare.net", "fastly.net",
    "fastly-edge.com",
)

AMAZON_LABELS = frozenset({"amazon", "aws", "amazonaws", "awsstatic", "awsapps", "amazonwebservices"})
AMAZON_DOMAINS = (
    "amazon.com", "amazonaws.com", "aws.dev", "awsapps.com", "amazonaws.com.cn", "awstrack.me", "amazon-adsystem.com",
)
MICROSOFT_LABELS = frozenset({
    "microsoft", "microsoftonline", "office365", "microsoft365", "azure", "windowsazure", "sharepoint", "onedrive",
    "outlook", "hotmail", "xbox", "skype", "msn", "bing",
})
MICROSOFT_DOMAINS = (
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com", "microsoft365.com", "live.com",
    "outlook.com", "hotmail.com", "sharepoint.com", "onedrive.com", "azure.com", "azure.net", "windows.net",
    "windows.com", "office.net", "windowsazure.com", "microsoftonline-p.com", "nsatc.net",
)
GOOGLE_LABELS = frozenset({"google", "gmail", "googlemail", "youtube", "googleapis", "googleusercontent", "gstatic", "withgoogle"})
APPLE_LABELS = frozenset({"apple", "appleid", "icloud", "itunes"})


@dataclass(frozen=True)
class Service:
    name: str
    owner: str
    names: tuple[str, ...]
    domains: tuple[str, ...]
    words: frozenset[str] = SIGN_IN_WORDS
    labels: frozenset[str] = frozenset()
    suffixes: tuple[str, ...] = ()
    addresses: tuple[str, ...] = ()
    region_words: frozenset[str] = frozenset()

    @property
    def owned_labels(self) -> frozenset[str]:
        return self.labels | frozenset(self.names)

    @property
    def spelled_out(self) -> tuple[str, ...]:
        return self.addresses or self.domains


def _plain(name: str, names: tuple[str, ...], domains: tuple[str, ...], words: frozenset[str] = SIGN_IN_WORDS) -> Service:
    return Service(name, name, names, domains, words)


SERVICES: tuple[Service, ...] = (
    Service(
        "AWS", "Amazon", ("aws", "amazonaws", "awsconsole"), AMAZON_DOMAINS,
        labels=AMAZON_LABELS, suffixes=("aws", "amazon"),
        addresses=("aws.amazon.com", "amazonaws.com", "signin.aws"), region_words=AWS_REGION_WORDS,
    ),
    Service(
        "Amazon", "Amazon", ("amazon",), AMAZON_DOMAINS,
        labels=AMAZON_LABELS, suffixes=("aws", "amazon"),
        addresses=("amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.ca",
                   "amazon.co.jp", "amazon.in", "amazon.com.au", "amazon.com.br", "amazon.com.mx", "amazon.nl"),
    ),
    Service(
        "Azure", "Microsoft", ("azure", "azureportal"), MICROSOFT_DOMAINS,
        labels=MICROSOFT_LABELS, suffixes=("microsoft", "azure"),
        addresses=("portal.azure.com", "azure.com", "azure.microsoft.com"),
    ),
    Service(
        "Microsoft 365", "Microsoft",
        ("microsoft", "microsoft365", "office365", "o365", "microsoftonline", "outlook", "onedrive", "sharepoint", "hotmail"),
        MICROSOFT_DOMAINS, labels=MICROSOFT_LABELS, suffixes=("microsoft", "azure"),
        addresses=("microsoftonline.com", "microsoft.com", "office.com", "office365.com", "microsoft365.com", "live.com",
                   "outlook.com", "sharepoint.com", "onedrive.com"),
    ),
    Service(
        "Google Cloud", "Google", ("googlecloud", "gcp"), ("google.com", "googleapis.com"),
        labels=GOOGLE_LABELS, suffixes=("google", "goog"),
        addresses=("cloud.google.com",),
    ),
    Service(
        "Google accounts", "Google", ("google", "gmail", "googlemail"),
        ("google.com", "gmail.com", "googlemail.com", "youtube.com", "google.co.uk"),
        labels=GOOGLE_LABELS, suffixes=("google", "goog"),
    ),
    Service(
        "Apple ID", "Apple", ("apple", "appleid", "icloud", "itunes"),
        ("apple.com", "icloud.com", "itunes.com", "cdn-apple.com", "aaplimg.com"),
        words=SIGN_IN_WORDS | {"id"}, labels=APPLE_LABELS, suffixes=("apple",),
        addresses=("apple.com", "icloud.com"),
    ),
    _plain("PayPal", ("paypal",), ("paypal.com", "paypal.me", "paypalobjects.com")),
    _plain("Stripe", ("stripe",), ("stripe.com",)),
    _plain("Revolut", ("revolut",), ("revolut.com",)),
    _plain("Venmo", ("venmo",), ("venmo.com",)),
    _plain("Cash App", ("cashapp",), ("cash.app",)),
    _plain("Klarna", ("klarna",), ("klarna.com",)),
    _plain("Coinbase", ("coinbase",), ("coinbase.com",)),
    _plain("Binance", ("binance",), ("binance.com", "binance.us")),
    _plain("MetaMask", ("metamask",), ("metamask.io",)),
    _plain("American Express", ("americanexpress", "amex"), ("americanexpress.com",), BANK_WORDS),
    _plain("Mastercard", ("mastercard",), ("mastercard.com",), BANK_WORDS),
    _plain("Chase", ("chase",), ("chase.com",), BANK_WORDS),
    _plain("Wells Fargo", ("wellsfargo",), ("wellsfargo.com",), BANK_WORDS),
    _plain("Bank of America", ("bankofamerica", "bofa"), ("bankofamerica.com",), BANK_WORDS),
    _plain("Capital One", ("capitalone",), ("capitalone.com",), BANK_WORDS),
    _plain("Citi", ("citi", "citibank"), ("citi.com", "citibank.com", "citibankonline.com", "citicards.com"), BANK_WORDS),
    _plain("U.S. Bank", ("usbank",), ("usbank.com",), BANK_WORDS),
    _plain("HSBC", ("hsbc",), ("hsbc.com", "hsbc.co.uk"), BANK_WORDS),
    _plain("Barclays", ("barclays", "barclaycard"), ("barclays.co.uk", "barclays.com", "barclaycard.co.uk"), BANK_WORDS),
    _plain("Lloyds Bank", ("lloydsbank", "lloydsbanking"), ("lloydsbank.com", "lloydsbank.co.uk", "lloydsbanking.com"), BANK_WORDS),
    _plain("NatWest", ("natwest",), ("natwest.com",), BANK_WORDS),
    _plain("Santander", ("santander",), ("santander.co.uk", "santander.com"), BANK_WORDS),
    _plain("Monzo", ("monzo",), ("monzo.com",), BANK_WORDS),
    Service("DHL", "DHL", ("dhl",), ("dhl.com", "dhl.de"), CARRIER_SIGN_IN_WORDS, labels=frozenset({"dhlparcel"})),
    _plain("UPS", ("ups",), ("ups.com",), CARRIER_WORDS),
    _plain("USPS", ("usps",), ("usps.com",), CARRIER_SIGN_IN_WORDS),
    _plain("FedEx", ("fedex",), ("fedex.com",), CARRIER_SIGN_IN_WORDS),
    _plain("Royal Mail", ("royalmail",), ("royalmail.com",), CARRIER_SIGN_IN_WORDS),
    _plain("Evri", ("evri",), ("evri.com",), CARRIER_SIGN_IN_WORDS),
    _plain("DPD", ("dpd",), ("dpd.com", "dpd.co.uk"), CARRIER_SIGN_IN_WORDS),
    _plain("Parcelforce", ("parcelforce",), ("parcelforce.com",), CARRIER_SIGN_IN_WORDS),
    _plain("Yodel", ("yodel",), ("yodel.co.uk",), CARRIER_WORDS),
    _plain("PostNL", ("postnl",), ("postnl.nl",), CARRIER_SIGN_IN_WORDS),
    _plain("Australia Post", ("auspost",), ("auspost.com.au",), CARRIER_SIGN_IN_WORDS),
    _plain("Canada Post", ("canadapost",), ("canadapost-postescanada.ca", "canadapost.ca"), CARRIER_SIGN_IN_WORDS),
    _plain("La Poste", ("laposte",), ("laposte.fr", "laposte.net"), CARRIER_SIGN_IN_WORDS),
    _plain("Correos", ("correos",), ("correos.es",), CARRIER_WORDS),
    _plain("An Post", ("anpost",), ("anpost.com", "anpost.ie"), CARRIER_SIGN_IN_WORDS),
    _plain("Netflix", ("netflix",), ("netflix.com",)),
    Service("Facebook", "Meta", ("facebook",), ("facebook.com", "fb.com", "messenger.com", "meta.com")),
    Service("Instagram", "Meta", ("instagram",), ("instagram.com", "facebook.com", "meta.com")),
    Service("WhatsApp", "Meta", ("whatsapp",), ("whatsapp.com", "whatsapp.net", "facebook.com", "meta.com")),
    _plain("LinkedIn", ("linkedin",), ("linkedin.com",)),
    _plain("Dropbox", ("dropbox",), ("dropbox.com",)),
    _plain("DocuSign", ("docusign",), ("docusign.com", "docusign.net")),
    Service("Steam", "Valve", ("steamcommunity", "steampowered"), ("steamcommunity.com", "steampowered.com")),
    Service("HMRC", "the UK government", ("hmrc",), ("hmrc.gov.uk",), words=TAX_WORDS, suffixes=("gov.uk",)),
    Service("DVLA", "the UK government", ("dvla",), ("dvla.gov.uk",), words=TAX_WORDS, suffixes=("gov.uk",)),
    _plain("TV Licensing", ("tvlicensing", "tvlicence"), ("tvlicensing.co.uk",)),
    Service(
        "RingGo", "RingGo", ("ringgo",), ("ringgo.co.uk", "myringgo.co.uk"),
        SIGN_IN_WORDS | {"parking", "pay", "payment", "my"}, labels=frozenset({"myringgo"}),
    ),
)
