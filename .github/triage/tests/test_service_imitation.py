from datetime import date, timedelta

import pytest

from triage import signals
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.policy import TYPOSQUAT_POOL
from triage.reputation import Registration
from triage.services import SERVICES
from triage.typosquat import Imitation, find_imitation

TODAY = date(2031, 4, 11)
HOST = "eu.west-1-console.site"
APEX = "west-1-console.site"


def imitated(host: str) -> str | None:
    found = find_imitation(host, {}, TYPOSQUAT_POOL)
    return found.service if found else None


def test_the_reported_console_address_imitates_aws() -> None:
    assert find_imitation(HOST, {}, TYPOSQUAT_POOL) == Imitation(
        "AWS",
        'it combines an AWS region label, eu.west-1, with "console", '
        "but west-1-console.site is not a domain Amazon is known to use",
    )


@pytest.mark.parametrize("host", [
    "eu-west-1-console.top", "us-east-1.signin-portal.xyz", "console.us.east-1-aws.click",
    "useast1-console.shop", "ap-southeast-2-signin.online", "us-gov-west-1-console.info", "aws-console-login.xyz",
    "signin-aws.top", "awsconsole-login.shop",
])
def test_a_region_label_or_the_aws_name_with_a_console_word_imitates_aws(host: str) -> None:
    assert imitated(host) == "AWS"


@pytest.mark.parametrize("host,service", [
    ("signin.aws.amazon.com.account-check.top", "AWS"),
    ("www.amazon.co.uk.order-check.top", "Amazon"),
    ("amazon-account-verify.shop", "Amazon"),
    ("portal-azure-login.xyz", "Azure"),
    ("login.microsoftonline.com.session-check.top", "Microsoft 365"),
    ("office365-login.click", "Microsoft 365"),
    ("sign-in-microsoft.top", "Microsoft 365"),
    ("google-cloud-console.xyz", "Google Cloud"),
    ("accounts-google.top", "Google accounts"),
    ("accounts.google.com.session-check.top", "Google accounts"),
    ("appleid-verify.shop", "Apple ID"),
    ("apple-id.signin-check.top", "Apple ID"),
    ("paypal-secure-login.shop", "PayPal"),
    ("paypalsecure.top", "PayPal"),
    ("chase-online-banking.top", "Chase"),
    ("hsbc-verify.click", "HSBC"),
    ("royal-mail-redelivery.top", "Royal Mail"),
    ("dhl-tracking.customs-fee.top", "DHL"),
    ("evri-reschedule.shop", "Evri"),
    ("netflix-billing.top", "Netflix"),
    ("hmrc-tax-refund.top", "HMRC"),
    ("my-ringgo.shop", "RingGo"),
    ("paypal-login.pages.dev", "PayPal"),
])
def test_a_name_built_to_look_like_a_sign_in_address_names_the_service(host: str, service: str) -> None:
    assert imitated(host) == service


@pytest.mark.parametrize("host", [
    "console.aws.amazon.com", "eu-west-1.console.aws.amazon.com", "eu-west-1.signin.aws.amazon.com",
    "signin.aws.amazon.com", "s3.eu-west-1.amazonaws.com", "ec2.us-east-1.amazonaws.com", "signin.aws",
    "eu-west-1.signin.aws", "d-1234567890.awsapps.com", "aws.amazon.co.jp", "www.amazon.co.uk", "portal.azure.com",
    "login.microsoftonline.com", "account.microsoft.com", "login.live.com", "outlook.office365.com",
    "console.cloud.google.com", "accounts.google.com", "accounts.google.co.uk", "myaccount.google.com",
    "appleid.apple.com", "idmsa.apple.com", "www.icloud.com", "www.paypal.com", "secure.chase.com",
    "www.security.hsbc.co.uk", "tracking.dhl.de", "www.royalmail.com", "www.tax.service.gov.uk", "www.hmrc.gov.uk",
    "www.dhlparcel.nl", "secure.lloydsbanking.com", "online.citibankonline.com", "r.us-east-1.awstrack.me",
    "appleid.cdn-apple.com", "login.microsoftonline-p.com", "www.myringgo.co.uk", "myringgo.com",
])
def test_a_provider_is_never_an_imitation_of_itself(host: str) -> None:
    assert imitated(host) is None


@pytest.mark.parametrize("host", [
    "ep-quiet-sea.eu-west-1.aws.acme-data.com", "console.eu-west-1.acme-cloud.com", "login.us-east-1.acme-apps.com",
    "eu-west-1.acme-status.com", "paypal.integrations.acme-shop.com", "aws-login.acme-corp.com",
    "acme-garden-furniture.com", "console.acme-games.com", "account.acme-energy.co.uk", "start-ups-portal.com",
    "least-1-console.com", "eu-west-10-console.com", "west-1-console.site", "acme-aws-east1.net",
    "us-east.3px.acme-aws.com",
])
def test_an_ordinary_or_third_party_regional_hostname_is_not_an_imitation(host: str) -> None:
    assert imitated(host) is None


@pytest.mark.parametrize("host", [
    "www.amazon.com.au.edgekey.net", "apple-support.akadns.net", "www.paypal.com.cdn.cloudflare.net",
    "acme-login.google.fastly-edge.com", "acme-aws-us-east-1-123456.us-east-1.elb.amazonaws.com",
    "aws-signin-assets.s3.amazonaws.com",
])
def test_a_cdn_name_or_a_name_on_the_provider_platform_is_not_an_imitation(host: str) -> None:
    assert imitated(host) is None


def test_a_spelled_out_address_counts_only_under_a_domain_outside_the_tranco_list() -> None:
    host = "www.paypal.com.acme-router.net"
    assert find_imitation(host, {}, TYPOSQUAT_POOL) is not None
    assert find_imitation(host, {"acme-router.net": 400_000}, TYPOSQUAT_POOL) is None


def test_a_popular_domain_is_never_an_imitation() -> None:
    assert find_imitation("paypal-login.acme-payments.com", {"acme-payments.com": 900}, TYPOSQUAT_POOL) is None
    assert find_imitation("paypal-login.acme-payments.com", {"acme-payments.com": 90_000}, TYPOSQUAT_POOL) is None
    assert find_imitation("login.paypal-acme.com", {"paypal-acme.com": 900}, TYPOSQUAT_POOL) is None
    assert find_imitation("login.paypal-acme.com", {"paypal-acme.com": 90_000}, TYPOSQUAT_POOL) is not None


def test_every_service_names_its_owner_and_at_least_one_domain() -> None:
    assert len({service.name for service in SERVICES}) == len(SERVICES)
    for service in SERVICES:
        assert service.owner and service.names and service.domains and service.words
        assert all(name == name.lower() and name.isalnum() for name in service.names)


def test_the_signal_names_the_service_and_the_reason() -> None:
    request = IssueRequest(9, "block", "Fake sign-in page", "Sam", "", HOST, HOST, category="malicious")
    item = Evidence(request, HOST, APEX)
    item.imitation = find_imitation(HOST, {}, TYPOSQUAT_POOL)
    item.registration = Registration(APEX, TODAY - timedelta(days=13))
    texts = [signal.text for signal in signals.collect(item, TODAY) if signal.lean == signals.TOWARD_BLOCK]
    assert texts[0] == (
        'The name imitates AWS: it combines an AWS region label, eu.west-1, with "console", '
        "but west-1-console.site is not a domain Amazon is known to use"
    )
