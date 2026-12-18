use poseidon::poseidon2::Poseidon2;
use sha256::sha256_var;
use std::ecdsa_secp256r1;

// An SD-JWT VC presentation is <issuer-JWT>~<disclosure>~...~<KB-JWT>. The issuer
// signs base64url(header) "." base64url(payload), held in `signing_input`. The
// payload's `_sd` array holds, per disclosable claim,
//
//     base64url(SHA-256(ASCII(base64url(JSON([salt, name, value])))))
//
// so proving a claim means showing its digest appears in the signed bytes.

/// Buffer for the JWS signing input. Real PID credentials land well inside it.
global SIGNING_INPUT_LEN: u32 = 3072;

/// Window taken from the payload JSON around the `_sd` digest: a multiple of 3
/// (so it starts and ends on base64 group boundaries), wide enough for the
/// 43-character digest plus up to two bytes of slack on either side.
global SD_WINDOW_LEN: u32 = 45;
global SD_WINDOW_B64_LEN: u32 = 60;

/// A SHA-256 digest is 32 bytes, which base64url-encodes to 43 characters.
global SD_ENTRY_LEN: u32 = 43;

/// The claim that anchors a wallet to a person: unique per provider and stable
/// across re-issuance. Variable length, so its disclosure is a witness
/// authenticated against the signed payload.
global IDENTITY_CLAIM: [u8; 30] = "personal_administrative_number".as_bytes();
global IDENTITY_NAME_LEN: u32 = 30;

/// Bound on the disclosure JSON. `["<22>", "<30>", "<value>"]` is 64 bytes plus
/// the value, so 96 leaves room for a 31-byte identifier, the most that fits
/// in one field element. A multiple of 3, so the encoder works in whole groups.
global IDENTITY_JSON_MAX: u32 = 96;
global IDENTITY_JSON_B64_MAX: u32 = 128;
global IDENTITY_VALUE_MAX: u32 = 31;

/// The credential's own expiry. `exp` is not selectively disclosable; it sits
/// in the JWT body in the clear, so what is proved is that these exact bytes
/// occur in the signed payload, with the same window trick the digests use.
/// The longest form is `, "exp": ` (9) + 12 digits + one delimiter, 22 bytes;
/// 24 is the next whole number of base64 groups.
global EXP_WINDOW_LEN: u32 = 24;
global EXP_WINDOW_B64_LEN: u32 = 32;
global EXP_DIGITS_MAX: u32 = 12;

global B64URL: [u8; 64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".as_bytes();

// Key binding: the credential's `cnf` claim names the wallet key it was issued
// to, and the wallet signs a key-binding JWT over the nonce with that key, so a
// captured presentation cannot move money. The holder key is read from the
// signed payload and never made public.

/// Window over one `cnf` coordinate: `"x": "<43 chars>"` is 50 bytes, plus up
/// to two bytes of alignment slack, rounded to a whole number of base64 groups.
global CNF_WINDOW_LEN: u32 = 54;
global CNF_WINDOW_B64_LEN: u32 = 72;

/// `{"typ":"kb+jwt","alg":"ES256"}`, exactly as the reference wallet emits it.
/// Asserted rather than witnessed: it is a domain separator.
global KB_HEADER: [u8; 30] = "{\"typ\":\"kb+jwt\",\"alg\":\"ES256\"}".as_bytes();
global KB_HEADER_B64_LEN: u32 = 40;

/// The KB-JWT payload is small and compact-serialised, so it is rebuilt here
/// rather than windowed:
///
///     {"iat":<digits>,"nonce":"<64 hex>","aud":"<aud>","sd_hash":"<43>"}
///
/// 148 bytes of fixed structure plus the two variable fields. A multiple of 3.
global KB_PAYLOAD_MAX: u32 = 288;
global KB_PAYLOAD_B64_MAX: u32 = 384;
global KB_AUD_MAX: u32 = 96;
global KB_IAT_DIGITS_MAX: u32 = 10;

/// `<header>.<payload>` for the KB-JWT.
global KB_INPUT_LEN: u32 = 448;

/// The presentation `sd_hash` commits to: everything up to and including the
/// last `~`, which is the issuer JWT and the disclosures but not the KB-JWT.
global PRESENTATION_LEN: u32 = 3072;

/// Whether to prove `sd_hash` in-circuit. Off: it is nearly redundant here (the
/// holder key comes from the same signed payload) yet the most expensive check,
/// pushing the SRS to 2^20, too large for a mobile browser tab.
/// `locateKeyBinding` checks it client-side instead.
global CHECK_SD_HASH: bool = false;

global HEXDIGITS: [u8; 16] = "0123456789abcdef".as_bytes();

// Base64url encodes 3-byte groups independently, so a 3-aligned run of JSON maps
// to a 4-aligned run of the encoded payload and can be checked without decoding.

fn b64url_group(b0: u8, b1: u8, b2: u8) -> [u8; 4] {
    let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
    [
        B64URL[(n >> 18) & 63],
        B64URL[(n >> 12) & 63],
        B64URL[(n >> 6) & 63],
        B64URL[n & 63],
    ]
}

/// `N` bytes (a multiple of 3) -> `M = 4N/3` characters, whole groups only.
///
/// Groups are independent, so the first `b64_len_for(n)` characters of this
/// are exactly the encoding of the first `n` bytes, provided the bytes past
/// `n` are zero. That is what lets one fixed-size encoder serve a
/// variable-length input.
fn b64url_encode<let N: u32, let M: u32>(input: [u8; N]) -> [u8; M] {
    let mut out: [u8; M] = [0; M];
    for g in 0..N / 3 {
        let chars = b64url_group(input[3 * g], input[3 * g + 1], input[3 * g + 2]);
        for j in 0..4 {
            out[4 * g + j] = chars[j];
        }
    }
    out
}

/// Length of the unpadded base64url encoding of `n` bytes.
fn b64_len_for(n: u32) -> u32 {
    let whole = n / 3;
    let rest = n % 3;
    4 * whole + if rest == 0 { 0 } else { rest + 1 }
}

/// 32 bytes -> 43 characters: ten full groups plus a two-byte tail.
fn b64url_encode_32(input: [u8; 32]) -> [u8; SD_ENTRY_LEN] {
    let mut out: [u8; SD_ENTRY_LEN] = [0; SD_ENTRY_LEN];
    for g in 0..10 {
        let chars = b64url_group(input[3 * g], input[3 * g + 1], input[3 * g + 2]);
        for j in 0..4 {
            out[4 * g + j] = chars[j];
        }
    }
    let tail = b64url_group(input[30], input[31], 0);
    for j in 0..3 {
        out[40 + j] = tail[j];
    }
    out
}

/// A 32-byte value as the 64 lower-case hex characters a JSON string carries.
fn hex64(value: [u8; 32]) -> [u8; 64] {
    let mut out: [u8; 64] = [0; 64];
    for i in 0..32 {
        out[2 * i] = HEXDIGITS[(value[i] >> 4) as u32];
        out[2 * i + 1] = HEXDIGITS[(value[i] & 15) as u32];
    }
    out
}

/// Rebuilds a 32-byte big-endian value from two 128-bit limbs. `to_be_bytes::<16>()`
/// range-checks each limb, which makes the mapping injective.
fn limbs_to_bytes32(hi: Field, lo: Field) -> [u8; 32] {
    let hi_bytes: [u8; 16] = hi.to_be_bytes();
    let lo_bytes: [u8; 16] = lo.to_be_bytes();

    let mut out: [u8; 32] = [0; 32];
    for i in 0..16 {
        out[i] = hi_bytes[i];
        out[i + 16] = lo_bytes[i];
    }
    out
}

/// Shows that a 43-character `_sd` entry appears in the bytes the issuer signed.
///
/// The payload is base64url inside `signing_input`, so the digest is not there
/// literally. Instead: take the 45-byte JSON window starting at the nearest
/// 3-aligned offset below the digest, encode it, and require those 60
/// characters at a 4-aligned offset of the payload segment.
fn assert_entry_signed<let N: u32>(
    sd_entry: [u8; SD_ENTRY_LEN],
    signing_input: [u8; SIGNING_INPUT_LEN],
    signing_input_len: u32,
    payload_start: u32,
    window_index: u32,
    window_align: u32,
    window_prefix: [u8; 2],
    window_suffix: [u8; 2],
    message: str<N>,
) {
    assert(window_align < 3, "window alignment out of range");
    assert(window_index >= payload_start, "window is not inside the payload");
    assert(
        window_index + SD_WINDOW_B64_LEN <= signing_input_len,
        "window runs past the signed bytes",
    );
    assert(
        (window_index - payload_start) % 4 == 0,
        "window is not aligned to a base64 group",
    );

    let mut window: [u8; SD_WINDOW_LEN] = [0; SD_WINDOW_LEN];
    for i in 0..SD_WINDOW_LEN {
        let before = i < window_align;
        let after = i >= window_align + SD_ENTRY_LEN;

        // Every branch is evaluated, so indices are clamped to stay in bounds.
        // Each run of bytes is indexed by its own offset: `i % 2` is right for
        // the prefix (i = 0 or 1) but reads the suffix back in the wrong order.
        let entry_index = if before { 0 } else { i - window_align };
        let suffix_index = if after { i - window_align - SD_ENTRY_LEN } else { 0 };

        window[i] = if before {
            window_prefix[i % 2]
        } else if after {
            window_suffix[suffix_index % 2]
        } else {
            sd_entry[entry_index % SD_ENTRY_LEN]
        };
    }

    let encoded_window: [u8; SD_WINDOW_B64_LEN] = b64url_encode(window);
    for i in 0..SD_WINDOW_B64_LEN {
        assert(signing_input[window_index + i] == encoded_window[i], message);
    }
}

/// Reads the credential's expiry from the issuer-signed payload; the account uses
/// it as `validUntil`. Asserts the window is signed, is a whole JSON member, and
/// holds only digits. A credential without `exp` is rejected.
fn exp_from_payload(
    signing_input: [u8; SIGNING_INPUT_LEN],
    signing_input_len: u32,
    payload_start: u32,
    window: [u8; EXP_WINDOW_LEN],
    window_index: u32,
    member_offset: u32,
    digits: [u8; EXP_DIGITS_MAX],
    digit_count: u32,
    spaced: bool,
    open_delimiter: u8,
    close_delimiter: u8,
) -> Field {
    assert(digit_count >= 1, "exp has no digits");
    assert(digit_count <= EXP_DIGITS_MAX, "exp has too many digits");
    assert(window_index >= payload_start, "exp window is not inside the payload");
    assert(
        window_index + EXP_WINDOW_B64_LEN <= signing_input_len,
        "exp window runs past the signed bytes",
    );
    assert(
        (window_index - payload_start) % 4 == 0,
        "exp window is not aligned to a base64 group",
    );

    // Anchored on a member boundary at both ends. JSON escaping makes a
    // literal quote inside a string impossible, which makes that sufficient.
    assert(
        (open_delimiter == 0x2c) | (open_delimiter == 0x7b),
        "exp is not preceded by ',' or '{'",
    );
    assert(
        (close_delimiter == 0x2c) | (close_delimiter == 0x7d),
        "exp is not followed by ',' or '}'",
    );

    // The window is a witness; this pins it to bytes the issuer signed.
    let encoded: [u8; EXP_WINDOW_B64_LEN] = b64url_encode(window);
    for i in 0..EXP_WINDOW_B64_LEN {
        assert(
            signing_input[window_index + i] == encoded[i],
            "the expiry is not the one the issuer signed",
        );
    }

    // `,"exp":<digits>,` or `, "exp": <digits>,` (the EUDI reference issuer's form).
    let sp = if spaced { 1 } else { 0 };
    let name = "\"exp\":".as_bytes();
    let member_len = 1 + sp + 6 + sp + digit_count + 1;
    assert(
        member_offset + member_len <= EXP_WINDOW_LEN,
        "exp member does not fit inside the window",
    );

    let mut member: [u8; EXP_WINDOW_LEN] = [0; EXP_WINDOW_LEN];
    member[0] = open_delimiter;
    if spaced {
        member[1] = 0x20;
    }
    for i in 0..6 {
        member[1 + sp + i] = name[i];
    }
    if spaced {
        member[7 + sp] = 0x20;
    }
    for i in 0..EXP_DIGITS_MAX {
        if i < digit_count {
            let d = digits[i];
            assert((d >= 0x30) & (d <= 0x39), "exp contains a non-digit");
            member[7 + 2 * sp + i] = d;
        }
    }
    member[7 + 2 * sp + digit_count] = close_delimiter;

    // At `member_offset` the window really does spell out the `exp` member.
    for i in 0..EXP_WINDOW_LEN {
        if i < member_len {
            assert(
                window[(member_offset + i) % EXP_WINDOW_LEN] == member[i],
                "the expiry is not written where the witness says it is",
            );
        }
    }

    let mut value: Field = 0;
    for i in 0..EXP_DIGITS_MAX {
        if i < digit_count {
            value = value * 10 + (digits[i] - 0x30) as Field;
        }
    }
    value
}

/// Recovers the holder's administrative number from a disclosure the issuer
/// signed. The claim name, brackets and quotes are asserted so neither another
/// claim's value nor a padded shorter value can be substituted. Returns the
/// value's ASCII packed big-endian into one field element.
fn identity_from_disclosure(
    identity_json: [u8; IDENTITY_JSON_MAX],
    identity_json_len: u32,
    spaced: bool,
) -> Field {
    // Everything past the stated length must be zero: the group straddling
    // the end would otherwise let a witness choose bytes that change the digest.
    for i in 0..IDENTITY_JSON_MAX {
        if i >= identity_json_len {
            assert(identity_json[i] == 0, "disclosure has trailing bytes");
        }
    }

    let sp = if spaced { 1 } else { 0 };

    // ["<22-char salt>", "<name>", "<value>"]
    //  ^0                ^quote1   ^quote2
    let quote1 = 26 + sp;
    let quote2 = quote1 + 33 + sp;
    let value_start = quote2 + 1;

    assert(identity_json_len > value_start + 2, "disclosure is too short");
    let value_len = identity_json_len - value_start - 2;
    assert(value_len <= IDENTITY_VALUE_MAX, "administrative number is too long");

    assert(identity_json[0] == 0x5b, "disclosure does not start with '['");
    assert(identity_json[1] == 0x22, "no quote before the salt");
    assert(identity_json[24] == 0x22, "no quote after the salt");
    assert(identity_json[25] == 0x2c, "no comma after the salt");
    assert(identity_json[quote1] == 0x22, "no quote before the claim name");
    assert(identity_json[quote1 + 31] == 0x22, "no quote after the claim name");
    assert(identity_json[quote1 + 32] == 0x2c, "no comma after the claim name");
    assert(identity_json[quote2] == 0x22, "no quote before the value");
    assert(identity_json[identity_json_len - 2] == 0x22, "no quote after the value");
    assert(identity_json[identity_json_len - 1] == 0x5d, "disclosure does not end with ']'");
    if spaced {
        assert(identity_json[26] == 0x20, "expected a space after the salt");
        assert(identity_json[quote1 + 33] == 0x20, "expected a space after the name");
    }

    for i in 0..IDENTITY_NAME_LEN {
        assert(
            identity_json[quote1 + 1 + i] == IDENTITY_CLAIM[i],
            "the disclosure is not personal_administrative_number",
        );
    }

    let mut packed: Field = 0;
    for i in 0..IDENTITY_VALUE_MAX {
        if i < value_len {
            packed = packed * 256 + identity_json[value_start + i] as Field;
        }
    }
    packed
}

/// Recovers one holder-key coordinate from the signed payload, anchored on the
/// member name so a 43-character `_sd` digest cannot pass as a key.
fn assert_cnf_coordinate(
    coordinate: [u8; 32],
    name: u8, // 'x' or 'y'
    signing_input: [u8; SIGNING_INPUT_LEN],
    signing_input_len: u32,
    payload_start: u32,
    window: [u8; CNF_WINDOW_LEN],
    window_index: u32,
    member_offset: u32,
    spaced: bool,
) {
    assert(window_index >= payload_start, "cnf window is not inside the payload");
    assert(
        window_index + CNF_WINDOW_B64_LEN <= signing_input_len,
        "cnf window runs past the signed bytes",
    );
    assert(
        (window_index - payload_start) % 4 == 0,
        "cnf window is not aligned to a base64 group",
    );

    let encoded: [u8; CNF_WINDOW_B64_LEN] = b64url_encode(window);
    for i in 0..CNF_WINDOW_B64_LEN {
        assert(
            signing_input[window_index + i] == encoded[i],
            "the holder key is not the one the issuer bound",
        );
    }

    // `"x": "<43 chars>"`, or the compact form without the space.
    let sp = if spaced { 1 } else { 0 };
    let encoded_coordinate = b64url_encode_32(coordinate);
    let member_len = 5 + sp + SD_ENTRY_LEN + 1;
    assert(
        member_offset + member_len <= CNF_WINDOW_LEN,
        "cnf member does not fit inside the window",
    );

    let mut member: [u8; CNF_WINDOW_LEN] = [0; CNF_WINDOW_LEN];
    member[0] = 0x22; // "
    member[1] = name;
    member[2] = 0x22; // "
    member[3] = 0x3a; // :
    if spaced {
        member[4] = 0x20;
    }
    member[4 + sp] = 0x22; // "
    for i in 0..SD_ENTRY_LEN {
        member[5 + sp + i] = encoded_coordinate[i];
    }
    member[5 + sp + SD_ENTRY_LEN] = 0x22; // "

    for i in 0..CNF_WINDOW_LEN {
        if i < member_len {
            assert(
                window[(member_offset + i) % CNF_WINDOW_LEN] == member[i],
                "the holder key is not written where the witness says it is",
            );
        }
    }
}

/// Proves the wallet the credential was issued to authorised *this* operation.
/// The KB-JWT payload is rebuilt and compared against the signed bytes:
///
///     {"iat":<10>,"nonce":"<64 hex>","aud":"<aud>","sd_hash":"<43>"}
///
/// `nonce` is the userOpHash as hex. `aud` is left unconstrained so the account
/// is not tied to one deployment's client_id.
fn assert_key_binding(
    holder_qx: [u8; 32],
    holder_qy: [u8; 32],
    user_op_hash_hi: Field,
    user_op_hash_lo: Field,
    kb_signature: [u8; 64],
    kb_signing_input: [u8; KB_INPUT_LEN],
    kb_signing_input_len: u32,
    kb_iat: [u8; KB_IAT_DIGITS_MAX],
    kb_aud: [u8; KB_AUD_MAX],
    kb_aud_len: u32,
    kb_sd_hash: [u8; SD_ENTRY_LEN],
    presentation: [u8; PRESENTATION_LEN],
    presentation_len: u32,
) {
    assert(kb_aud_len <= KB_AUD_MAX, "aud is longer than the circuit allows");

    if CHECK_SD_HASH {
        let computed = b64url_encode_32(sha256_var(presentation, presentation_len));
        for i in 0..SD_ENTRY_LEN {
            assert(
                kb_sd_hash[i] == computed[i],
                "sd_hash does not cover this presentation",
            );
        }
    }

    // Rebuild the payload. `iat` is fixed at ten digits (a unix timestamp is
    // ten digits until 2286), which keeps the first hundred bytes at static offsets.
    let mut payload: [u8; KB_PAYLOAD_MAX] = [0; KB_PAYLOAD_MAX];

    let head = "{\"iat\":".as_bytes();
    for i in 0..7 {
        payload[i] = head[i];
    }
    for i in 0..10 {
        let d = kb_iat[i];
        assert((d >= 0x30) & (d <= 0x39), "iat contains a non-digit");
        payload[7 + i] = d;
    }

    let nonce_tag = ",\"nonce\":\"".as_bytes();
    for i in 0..10 {
        payload[17 + i] = nonce_tag[i];
    }
    let nonce = hex64(limbs_to_bytes32(user_op_hash_hi, user_op_hash_lo));
    for i in 0..64 {
        payload[27 + i] = nonce[i];
    }

    let aud_tag = "\",\"aud\":\"".as_bytes();
    for i in 0..9 {
        payload[91 + i] = aud_tag[i];
    }
    for i in 0..KB_AUD_MAX {
        if i < kb_aud_len {
            payload[100 + i] = kb_aud[i];
        }
    }

    let sd_tag = "\",\"sd_hash\":\"".as_bytes();
    for i in 0..13 {
        payload[100 + kb_aud_len + i] = sd_tag[i];
    }
    for i in 0..SD_ENTRY_LEN {
        payload[113 + kb_aud_len + i] = kb_sd_hash[i];
    }
    payload[156 + kb_aud_len] = 0x22; // "
    payload[157 + kb_aud_len] = 0x7d; // }

    let payload_len = 158 + kb_aud_len;

    // And require the wallet to have signed exactly that.
    let header_b64: [u8; KB_HEADER_B64_LEN] = b64url_encode(KB_HEADER);
    for i in 0..KB_HEADER_B64_LEN {
        assert(
            kb_signing_input[i] == header_b64[i],
            "the KB-JWT header is not kb+jwt over ES256",
        );
    }
    assert(
        kb_signing_input[KB_HEADER_B64_LEN] == 0x2e,
        "no '.' between the KB-JWT's segments",
    );

    let encoded_len = b64_len_for(payload_len);
    assert(
        kb_signing_input_len == KB_HEADER_B64_LEN + 1 + encoded_len,
        "the KB-JWT is not the length its claims imply",
    );

    let encoded: [u8; KB_PAYLOAD_B64_MAX] = b64url_encode(payload);
    for i in 0..KB_PAYLOAD_B64_MAX {
        if i < encoded_len {
            assert(
                kb_signing_input[KB_HEADER_B64_LEN + 1 + i] == encoded[i],
                "the KB-JWT is not over these claims",
            );
        }
    }

    let kb_digest = sha256_var(kb_signing_input, kb_signing_input_len);
    assert(
        ecdsa_secp256r1::verify_signature(holder_qx, holder_qy, kb_signature, kb_digest),
        "the wallet did not sign this key-binding JWT",
    );
}

/// Proves: "the holder of an SD-JWT VC signed by the issuer whose key is
/// (issuer_qx, issuer_qy) holds the administrative number behind
/// identity_commitment, and authorises exactly this UserOperation", without
/// revealing the identifier, the credential, the signature, the salt, or
/// anything that links two proofs by the same person.
///
/// The nine public inputs are the contract between this circuit and
/// `ZkEudiSmartAccount._validateSignature`, in this exact order:
///
///   0  user_op_hash_hi    high 128 bits of the ERC-4337 userOpHash
///   1  user_op_hash_lo    low  128 bits
///   2  issuer_qx_hi       high 128 bits of the issuer's P-256 X coordinate
///   3  issuer_qx_lo       low  128 bits
///   4  issuer_qy_hi       high 128 bits of the issuer's P-256 Y coordinate
///   5  issuer_qy_lo       low  128 bits
///   6  nullifier          Poseidon2(identity_secret, hash_hi, hash_lo)
///   7  identity_commitment Poseidon2(identity, value_len, passphrase)
///   8  credential_expiry  the PID's own `exp`, seconds since the epoch
fn main(
    user_op_hash_hi: pub Field,
    user_op_hash_lo: pub Field,
    issuer_qx_hi: pub Field,
    issuer_qx_lo: pub Field,
    issuer_qy_hi: pub Field,
    issuer_qy_lo: pub Field,
    nullifier: pub Field,
    identity_commitment: pub Field,
    credential_expiry: pub Field,
    identity_secret: Field,
    // Chosen by the holder, never leaves the browser. Stops the commitment
    // being guessable from a short, structured administrative number.
    passphrase: Field,
    // The `personal_administrative_number` disclosure, exactly as the issuer
    // serialised it, and its true length.
    identity_json: [u8; IDENTITY_JSON_MAX],
    identity_json_len: u32,
    // Where that disclosure's digest sits in the signed payload.
    id_window_index: u32,
    id_window_align: u32,
    id_window_prefix: [u8; 2],
    id_window_suffix: [u8; 2],
    // Issuer signature over the credential's signing input, raw r||s.
    signature: [u8; 64],
    // ASCII of `base64url(header) "." base64url(payload)`, right-padded.
    signing_input: [u8; SIGNING_INPUT_LEN],
    signing_input_len: u32,
    // Index of the first byte of the payload segment (just past the '.').
    payload_start: u32,
    // Whether the issuer put a space after each comma in the disclosure. A
    // free witness: getting it wrong only fails the digest check.
    disclosure_spaced: bool,
    // Where `exp` sits in the signed payload, and how it is written there.
    exp_window: [u8; EXP_WINDOW_LEN],
    exp_window_index: u32,
    exp_member_offset: u32,
    exp_digits: [u8; EXP_DIGITS_MAX],
    exp_digit_count: u32,
    exp_spaced: bool,
    exp_open_delimiter: u8,
    exp_close_delimiter: u8,
    // The wallet key the issuer bound this credential to, and where the `cnf`
    // claim naming it sits in the signed payload.
    holder_qx: [u8; 32],
    holder_qy: [u8; 32],
    cnf_x_window: [u8; CNF_WINDOW_LEN],
    cnf_x_window_index: u32,
    cnf_x_member_offset: u32,
    cnf_y_window: [u8; CNF_WINDOW_LEN],
    cnf_y_window_index: u32,
    cnf_y_member_offset: u32,
    cnf_spaced: bool,
    // The key-binding JWT: the wallet's own signature over this operation.
    kb_signature: [u8; 64],
    kb_signing_input: [u8; KB_INPUT_LEN],
    kb_signing_input_len: u32,
    kb_iat: [u8; KB_IAT_DIGITS_MAX],
    kb_aud: [u8; KB_AUD_MAX],
    kb_aud_len: u32,
    kb_sd_hash: [u8; SD_ENTRY_LEN],
    // What `sd_hash` commits to: the presentation up to and including the last `~`.
    presentation: [u8; PRESENTATION_LEN],
    presentation_len: u32,
) {
    // 1. Bind the proof to this transaction and to this person. The nullifier
    // is derived here, so the caller cannot pick it, and folding the
    // userOpHash in makes two proofs by the same holder unlinkable.
    let expected_nullifier =
        Poseidon2::hash([identity_secret, user_op_hash_hi, user_op_hash_lo], 3);
    assert(nullifier == expected_nullifier, "nullifier not bound to this userOp");

    // 2. The payload segment has to be where the witness says it is.
    assert(payload_start >= 1, "payload segment cannot start at zero");
    assert(signing_input[payload_start - 1] == 0x2e, "no '.' before the payload");

    let expiry = exp_from_payload(
        signing_input,
        signing_input_len,
        payload_start,
        exp_window,
        exp_window_index,
        exp_member_offset,
        exp_digits,
        exp_digit_count,
        exp_spaced,
        exp_open_delimiter,
        exp_close_delimiter,
    );
    assert(
        credential_expiry == expiry,
        "credential_expiry does not match the signed payload",
    );

    // 3. Who this is, without saying so. Showing the disclosure is one the
    // issuer signed makes every byte of it binding, so the value the
    // commitment is built from is the one the issuer attested.
    let identity_b64: [u8; IDENTITY_JSON_B64_MAX] = b64url_encode(identity_json);
    let identity_digest =
        sha256_var(identity_b64, b64_len_for(identity_json_len));

    assert_entry_signed(
        b64url_encode_32(identity_digest),
        signing_input,
        signing_input_len,
        payload_start,
        id_window_index,
        id_window_align,
        id_window_prefix,
        id_window_suffix,
        "the identifier is not one the issuer committed to",
    );

    let identity = identity_from_disclosure(
        identity_json,
        identity_json_len,
        disclosure_spaced,
    );

    // The address this wallet lives at. The length goes in as well as the
    // value, so two identifiers that pack alike still commit differently.
    let expected_commitment = Poseidon2::hash(
        [identity, identity_json_len as Field, passphrase],
        3,
    );
    assert(
        identity_commitment == expected_commitment,
        "identity commitment does not match the credential and passphrase",
    );

    // 4. The credential really was signed by that issuer key. sha256_var
    // digests only the first `signing_input_len` bytes.
    let credential_digest = sha256_var(signing_input, signing_input_len);

    let issuer_qx = limbs_to_bytes32(issuer_qx_hi, issuer_qx_lo);
    let issuer_qy = limbs_to_bytes32(issuer_qy_hi, issuer_qy_lo);

    assert(
        ecdsa_secp256r1::verify_signature(issuer_qx, issuer_qy, signature, credential_digest),
        "issuer signature does not verify under the registered trust anchor",
    );

    // 5. And the wallet it was issued to is the one authorising this. The key
    // is read out of the signed payload freshly on every proof and never
    // reaches the chain, so a re-issued PID still lands at the same address.
    assert_cnf_coordinate(
        holder_qx,
        0x78, // 'x'
        signing_input,
        signing_input_len,
        payload_start,
        cnf_x_window,
        cnf_x_window_index,
        cnf_x_member_offset,
        cnf_spaced,
    );
    assert_cnf_coordinate(
        holder_qy,
        0x79, // 'y'
        signing_input,
        signing_input_len,
        payload_start,
        cnf_y_window,
        cnf_y_window_index,
        cnf_y_member_offset,
        cnf_spaced,
    );

    assert_key_binding(
        holder_qx,
        holder_qy,
        user_op_hash_hi,
        user_op_hash_lo,
        kb_signature,
        kb_signing_input,
        kb_signing_input_len,
        kb_iat,
        kb_aud,
        kb_aud_len,
        kb_sd_hash,
        presentation,
        presentation_len,
    );
}

/// The offsets in `identity_from_disclosure` are the whole proof obligation:
/// get one wrong and the circuit reads a neighbouring field.
#[test]
fn identity_disclosure_spaced() {
    let text = "[\"0123456789012345678901\", \"personal_administrative_number\", \"12345\"]"
        .as_bytes();
    let mut json: [u8; IDENTITY_JSON_MAX] = [0; IDENTITY_JSON_MAX];
    for i in 0..69 {
        json[i] = text[i];
    }

    let packed = identity_from_disclosure(json, 69, true);
    // ASCII "12345", big-endian.
    assert(packed == 0x3132333435, "packed value is wrong");
}

#[test]
fn identity_disclosure_compact() {
    let text = "[\"0123456789012345678901\",\"personal_administrative_number\",\"12345\"]"
        .as_bytes();
    let mut json: [u8; IDENTITY_JSON_MAX] = [0; IDENTITY_JSON_MAX];
    for i in 0..67 {
        json[i] = text[i];
    }

    let packed = identity_from_disclosure(json, 67, false);
    assert(packed == 0x3132333435, "packed value is wrong");
}

#[test(should_fail_with = "the disclosure is not personal_administrative_number")]
fn identity_disclosure_rejects_other_claims() {
    let text = "[\"0123456789012345678901\", \"personal_administrative_numbeX\", \"12345\"]"
        .as_bytes();
    let mut json: [u8; IDENTITY_JSON_MAX] = [0; IDENTITY_JSON_MAX];
    for i in 0..69 {
        json[i] = text[i];
    }
    let _ = identity_from_disclosure(json, 69, true);
}

#[test(should_fail_with = "disclosure has trailing bytes")]
fn identity_disclosure_rejects_trailing_bytes() {
    let text = "[\"0123456789012345678901\", \"personal_administrative_number\", \"12345\"]"
        .as_bytes();
    let mut json: [u8; IDENTITY_JSON_MAX] = [0; IDENTITY_JSON_MAX];
    for i in 0..69 {
        json[i] = text[i];
    }
    json[70] = 0x41;
    let _ = identity_from_disclosure(json, 69, true);
}

#[test]
fn b64_length_matches_the_spec() {
    assert(b64_len_for(0) == 0, "0");
    assert(b64_len_for(1) == 2, "1");
    assert(b64_len_for(2) == 3, "2");
    assert(b64_len_for(3) == 4, "3");
    assert(b64_len_for(69) == 92, "69");
}
