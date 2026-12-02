"""
Pure helpers over the choice metadata (choices.py): post-quantum detection and proposal-string rendering for
strongSwan and FortiGate. No database access — models call these with their field values.
"""

from itertools import product

from .choices import (
    EncryptionAlgorithmChoices,
    ESNChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    PrfAlgorithmChoices,
)

ADDKE_SLOTS = range(1, 8)  # addke1 .. addke7 (RFC 9370)


def is_aead(value):
    item = EncryptionAlgorithmChoices.get(value)
    return bool(item and item.has('aead'))


def any_aead(values):
    return any(is_aead(v) for v in values or ())


def all_aead(values):
    return bool(values) and all(is_aead(v) for v in values)


def has_pq(*ke_lists):
    """True when any key exchange method in any of the lists is post-quantum."""
    for values in ke_lists:
        for value in values or ():
            item = KeyExchangeMethodChoices.get(value)
            if item and item.has('pq'):
                return True
    return False


def unsupported(platform, pairs):
    """
    Labels of every selected value without a keyword on `platform` ('strongswan' / 'fortigate').
    `pairs` is an iterable of (ChoiceSet, values).
    """
    missing = []
    for choice_set, values in pairs:
        for value in values or ():
            item = choice_set.get(value)
            if item is None or getattr(item, platform) is None:
                missing.append(choice_set.label(value))
    return missing


def _keywords(choice_set, values):
    return [choice_set.get(v).strongswan for v in values or ()]


def strongswan_proposal(encryption=(), integrity=(), prf=(), key_exchange=(), addke=(), esn=None):
    """
    One strongSwan proposal string, e.g. "aes256gcm16-prfsha384-x25519-ke1_mlkem768".
    `addke` is a sequence of (values, optional) per slot, slot 1 first. Returns None when any selected value
    has no strongSwan keyword.
    """
    pairs = [
        (EncryptionAlgorithmChoices, encryption),
        (IntegrityAlgorithmChoices, integrity),
        (PrfAlgorithmChoices, prf),
        (KeyExchangeMethodChoices, key_exchange),
    ] + [(KeyExchangeMethodChoices, values) for values, _optional in addke]
    if unsupported('strongswan', pairs):
        return None

    parts = (
        _keywords(EncryptionAlgorithmChoices, encryption)
        + _keywords(IntegrityAlgorithmChoices, integrity)
        + _keywords(PrfAlgorithmChoices, prf)
        + _keywords(KeyExchangeMethodChoices, key_exchange)
    )
    for slot, (values, optional) in enumerate(addke, start=1):
        parts += [f'ke{slot}_{kw}' for kw in _keywords(KeyExchangeMethodChoices, values)]
        if values and optional:
            parts.append(f'ke{slot}_none')
    if esn == ESNChoices.BOTH:
        parts += ['esn', 'noesn']
    elif esn:
        parts.append(esn)
    return '-'.join(parts)


def fortigate_proposal(encryption=(), integrity=(), prf=()):
    """
    FortiGate "set proposal" value: space-separated <enc>-<hash> pairs. AEAD ciphers pair with the PRF (IKE) or
    stand alone (ESP); other ciphers pair with each integrity algorithm. Key exchange (dhgrp / addkeN) is rendered
    separately on FortiGate, so it is not part of this string. Returns None when any selected value has no
    FortiGate keyword.
    """
    pairs = [
        (EncryptionAlgorithmChoices, encryption),
        (IntegrityAlgorithmChoices, integrity),
        (PrfAlgorithmChoices, prf),
    ]
    if unsupported('fortigate', pairs):
        return None

    enc = [EncryptionAlgorithmChoices.get(v).fortigate for v in encryption or ()]
    if all_aead(encryption):
        prfs = [PrfAlgorithmChoices.get(v).fortigate for v in prf or ()]
        combos = [f'{e}-{p}' for e, p in product(enc, prfs)] if prfs else enc
    else:
        hashes = [IntegrityAlgorithmChoices.get(v).fortigate for v in integrity or ()]
        combos = [f'{e}-{h}' for e, h in product(enc, hashes)]
    return ' '.join(combos)


def one(value):
    """A single (possibly empty) value as the list the renderers above take."""
    return [] if value in (None, '') else [value]


#
# FortiGate: one proposal list and one dhgrp / addkeN list per phase (security spec §4)
#


def _dedup(values):
    seen = []
    for value in values:
        if value is not None and value not in seen:
            seen.append(value)
    return seen


def _slots(items):
    return max((len(item['addke']) for item in items), default=0)


def fortigate_rendering(items, phase2=False):
    """
    The FortiGate phase 1 / phase 2 lines for an ordered list of single-combination proposals. Each item is
    {'pair': FortiGate enc-hash pair, 'ke': primary / PFS group or None, 'addke': [values of addke1..N]}.
    """
    kes = _dedup(item['ke'] for item in items)
    lines = [f'set proposal {" ".join(_dedup(item["pair"] for item in items))}']
    if phase2:
        lines.append('set pfs enable' if kes else 'set pfs disable')
    if kes:
        lines.append(f'set dhgrp {" ".join(KeyExchangeMethodChoices.get(k).fortigate for k in kes)}')
    for n in range(_slots(items)):
        values = _dedup(item['addke'][n] if n < len(item['addke']) else None for item in items)
        if values:
            lines.append(f'set addke{n + 1} {" ".join(str(KeyExchangeMethodChoices.get(v).iana) for v in values)}')
    return '\n'.join(lines)


def fortigate_widening(items, phase2=False):
    """
    Combinations FortiGate will accept although no proposal lists them: FortiGate pairs every enc-hash pair with
    every group and every additional KE of the phase, so anything short of the full cross product is widened.
    """
    slots = _slots(items)

    def key(item):
        return (item['pair'], item['ke'], *(item['addke'] + [None] * (slots - len(item['addke']))))

    listed = [key(item) for item in items]
    columns = [list(dict.fromkeys(column)) for column in zip(*listed)] if listed else []
    extras = [combo for combo in product(*columns) if combo not in listed]
    return [_describe(combo, phase2) for combo in extras]


def _describe(combo, phase2):
    pair, ke, *addke = combo
    parts = [pair]
    if ke is None:
        parts.append('no PFS' if phase2 else 'no key exchange')
    else:
        parts.append(KeyExchangeMethodChoices.label(ke))
    for n, value in enumerate(addke, start=1):
        parts.append(f'ADDKE {n} {KeyExchangeMethodChoices.label(value)}' if value is not None else f'no ADDKE {n}')
    return ' + '.join(parts)
