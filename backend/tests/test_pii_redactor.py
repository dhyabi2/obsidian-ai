"""
Tests for the CRYPTO_ADDRESS finder in `pii_redactor`.

Pure logic: the redactor takes text and a PrivacyModeConfig and returns the
text with each address replaced by a placeholder (or masked).
"""
from pii_redactor import PrivacyModeConfig, redact_text

CRYPTO_ONLY = PrivacyModeConfig(enabled=True, entities=("CRYPTO_ADDRESS",))

# Public, checksum-valid addresses: Nano's genesis account and its burn address.
NANO_GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
NANO_BURN_LEGACY = "xrb_1111111111111111111111111111111111111111111111111111hifc8npp"


def test_bitcoin_and_ethereum_addresses_are_redacted():
    text = "pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or 0x52908400098527886E0F7030069857D2E4169EE7"
    assert redact_text(text, CRYPTO_ONLY) == "pay [REDACTED_CRYPTO_ADDRESS] or [REDACTED_CRYPTO_ADDRESS]"


def test_nano_address_is_redacted():
    text = f"send XNO to {NANO_GENESIS} today"
    assert redact_text(text, CRYPTO_ONLY) == "send XNO to [REDACTED_CRYPTO_ADDRESS] today"


def test_legacy_xrb_prefix_is_redacted():
    assert redact_text(NANO_BURN_LEGACY, CRYPTO_ONLY) == "[REDACTED_CRYPTO_ADDRESS]"


def test_nano_address_mask_keeps_last_four():
    masked = redact_text(NANO_GENESIS, PrivacyModeConfig(enabled=True, entities=("CRYPTO_ADDRESS",), strategy="mask"))
    assert masked == "*" * (len(NANO_GENESIS) - 4) + "ohr3"


def test_nano_address_with_bad_checksum_is_left_alone():
    typo = NANO_GENESIS[:-1] + "4"
    assert redact_text(f"ref {typo}", CRYPTO_ONLY) == f"ref {typo}"


def test_disabled_config_is_a_no_op():
    assert redact_text(NANO_GENESIS, PrivacyModeConfig(enabled=False)) == NANO_GENESIS
