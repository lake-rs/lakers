use crate::InitiatorIdentity;
use lakers_shared::crypto::{
    aes_ccm_decrypt, aes_ccm_encrypt, hkdf_expand, hkdf_extract, p256_ecdh, sha256_digest, Cal,
    Sha256,
};
use lakers_shared::{
    decode_plaintext_4, encode_info, parse_bstr_message, parse_message_1, parse_message_2,
    BufferCiphertext2, BufferCiphertext3, BufferCiphertext4, BufferContext, BufferMessage1,
    BufferMessage2, BufferMessage3, BufferMessage4, BufferPlaintext2, BufferPlaintext3,
    BufferPlaintext4, BufferPsk, BufferSignature, BytesCcmIvLen, BytesCcmKeyLen, BytesHashLen,
    BytesMac, BytesP256ElemLen, Completed, ConnId, Credential, CredentialTransfer, EadItems,
    IdCred, InitiatorStart, LAKEError, LAKEMethod, LakeBuffer, LakeMessageBuffer,
    ParsedMessage2Details, PrepareMessage2Details, ProcessedM2, ProcessedM2MethodSpecifics,
    ProcessedM3, ProcessingM1, ProcessingM2, ProcessingM2MethodSpecifics, ProcessingM3,
    ProcessingM3MethodSpecifics, ResponderStart, WaitM2, WaitM3, WaitM3MethodSpecifics, WaitM4,
    AES_CCM_TAG_LEN, CBOR_BYTE_STRING, CBOR_MAJOR_ARRAY, CBOR_MAJOR_BYTE_STRING,
    CBOR_MAJOR_TEXT_STRING, CBOR_UINT_1BYTE, LAKE_SUPPORTED_SUITES, MAC_LENGTH_2, MAC_LENGTH_3,
    MAC_LENGTH_SIG, MAX_BUFFER_LEN, MAX_KDF_CONTEXT_LEN, MAX_MESSAGE_SIZE_LEN, MAX_SUITES_LEN,
    P256_ELEM_LEN, SHA256_DIGEST_LEN,
};
mod psk;
mod sig;
mod stat;

use psk::{
    i_parse_message_2_psk, i_prepare_message_3_psk, i_verify_message_2_psk,
    r_parse_message_3_psk_with_cred_resolver, r_prepare_message_2_psk, r_verify_message_3_psk,
};
use sig::{
    i_parse_message_2_sig, i_prepare_message_3_sig, i_verify_message_2_sig, r_parse_message_3_sig,
    r_prepare_message_2_sig, r_verify_message_3_sig,
};
use stat::{
    i_parse_message_2_stat, i_prepare_message_3_stat, i_verify_message_2_stat,
    r_parse_message_3_stat, r_prepare_message_2_stat, r_verify_message_3_stat,
};
//FIXME: maybe not the best place to put it. shared/src/lib?
// Temporary result used by method-specific message_2 preparation before the
// shared code encrypts ciphertext_2 and constructs WaitM3.
#[derive(Debug)]
struct PreparedMessage2 {
    plaintext_2: BufferPlaintext2,
    prk_3e2m: BytesHashLen,
    th_3: BytesHashLen,
    method_specifics: WaitM3MethodSpecifics,
}
#[derive(Debug)]
struct ParsedMessage3 {
    method_specifics: ProcessingM3MethodSpecifics,
    plaintext_3: BufferPlaintext3,
    id_cred: IdCred,
    ead_3: EadItems,
}
#[derive(Debug)]
struct DecodedMessage2 {
    method_specifics: ProcessingM2MethodSpecifics,
    c_r: ConnId,
    parsed_details: ParsedMessage2Details,
    ead_2: EadItems,
}
#[derive(Debug)]
struct VerifiedMessage2<C: Cal> {
    method_specifics: ProcessedM2MethodSpecifics<C>,
    prk_3e2m: BytesHashLen,
    prk_4e3m: BytesHashLen,
    th_3: BytesHashLen,
}
#[derive(Debug)]
struct PreparedMessage3 {
    message_3: BufferMessage3,
    th_4: BytesHashLen,
}
#[derive(Debug)]
struct VerifiedMessage3 {
    prk_4e3m: BytesHashLen,
    th_4: BytesHashLen,
}

#[derive(Debug)]
enum SignatureOrMac {
    Mac(BytesMac),
    Signature(BufferSignature),
}

impl SignatureOrMac {
    fn as_slice(&self) -> &[u8] {
        match self {
            SignatureOrMac::Mac(mac) => mac.as_slice(),
            SignatureOrMac::Signature(signature) => signature.as_slice(),
        }
    }
}

impl From<BytesMac> for SignatureOrMac {
    fn from(value: BytesMac) -> Self {
        SignatureOrMac::Mac(value)
    }
}
impl From<BufferSignature> for SignatureOrMac {
    fn from(value: BufferSignature) -> Self {
        SignatureOrMac::Signature(value)
    }
}

pub fn lake_exporter(
    state: &Completed,
    crypto: &mut impl Cal,
    label: u8,
    context: &[u8],
    result: &mut [u8],
) {
    lake_kdf(crypto, &state.prk_exporter, label, context, result);
}

pub fn lake_key_update(
    state: &mut Completed,
    crypto: &mut impl Cal,
    context: &[u8],
) -> BytesHashLen {
    // new PRK_out
    state.prk_out = lake_kdf_owned(crypto, &state.prk_out, 11u8, context);

    // new PRK_exporter
    state.prk_exporter = lake_kdf_owned(crypto, &state.prk_out, 10u8, &[]);

    state.prk_out
}

pub fn r_process_message_1(
    state: &ResponderStart,
    crypto: &mut impl Cal,
    message_1: &BufferMessage1,
) -> Result<(ProcessingM1, ConnId, EadItems), LAKEError> {
    // Step 1: decode message_1
    // g_x will be saved to the state
    if let Ok((method, suites_i, g_x, c_i, ead_1)) = parse_message_1(message_1) {
        // verify that the method is supported
        let method = LAKEMethod::try_from(method)?;

        match method {
            LAKEMethod::SigSig | LAKEMethod::StatStat | LAKEMethod::PSK => {
                // Step 2: verify that the selected cipher suite is supported
                if suites_i[suites_i.len() - 1] == LAKE_SUPPORTED_SUITES[0] {
                    // hash message_1 and save the hash to the state to avoid saving the whole message
                    let h_message_1 = sha256_digest(crypto, message_1.as_slice());
                    Ok((
                        ProcessingM1 {
                            method: method,
                            y: state.y,
                            g_y: state.g_y,
                            c_i,
                            g_x,
                            h_message_1,
                        },
                        c_i,
                        ead_1,
                    ))
                } else {
                    Err(LAKEError::UnsupportedCipherSuite)
                }
            }
            // If lakers-shared gets merged into lakers, this can be removed:
            _ => Err(LAKEError::UnsupportedMethod),
        }
    } else {
        Err(LAKEError::ParsingError)
    }
}

pub fn r_prepare_message_2<C: Cal>(
    state: &ProcessingM1,
    crypto: &mut C,
    cred_r: Credential,
    method_details: PrepareMessage2Details<'_, C>,
    c_r: ConnId,
    ead_2: &EadItems,
) -> Result<(WaitM3, BufferMessage2), LAKEError> {
    let th_2 = compute_th_2(crypto, &state.g_y, &state.h_message_1);
    let prk_2e = compute_prk_2e(crypto, &state.y, &state.g_x, &th_2);

    let prepared = match (state.method, method_details) {
        (LAKEMethod::StatStat, PrepareMessage2Details::StatStat { r, cred_transfer }) => {
            r_prepare_message_2_stat(
                state,
                crypto,
                cred_r,
                r,
                c_r,
                cred_transfer,
                ead_2,
                &th_2,
                &prk_2e,
            )?
        }
        (LAKEMethod::SigSig, PrepareMessage2Details::SigSig { r, cred_transfer }) => {
            r_prepare_message_2_sig(crypto, cred_r, r, c_r, cred_transfer, ead_2, &th_2, &prk_2e)?
        }
        (LAKEMethod::PSK, PrepareMessage2Details::Psk) => {
            r_prepare_message_2_psk(crypto, cred_r, c_r, ead_2, &th_2, &prk_2e)?
        }
        _ => return Err(LAKEError::UnsupportedMethod),
    };

    let mut ct: BufferCiphertext2 = BufferCiphertext2::new();
    ct.fill_with_slice(prepared.plaintext_2.as_slice()).unwrap(); // TODO(hax): can we prove with hax that this won't panic since they use the same underlying buffer length?

    let ciphertext_2 = encrypt_decrypt_ciphertext_2(crypto, &prk_2e, &th_2, &ct);

    ct.fill_with_slice(ciphertext_2.as_slice()).unwrap(); // TODO(hax): same as just above.

    let message_2 = encode_message_2(&state.g_y, &ct);

    Ok((
        WaitM3 {
            method_specifics: prepared.method_specifics,
            y: state.y,
            prk_3e2m: prepared.prk_3e2m,
            th_3: prepared.th_3,
        },
        message_2,
    ))
}

pub fn r_parse_message_3(
    state: &WaitM3,
    crypto: &mut impl Cal,
    message_3: &BufferMessage3,
) -> Result<(ProcessingM3, IdCred, EadItems), LAKEError> {
    let parsed = match &state.method_specifics {
        WaitM3MethodSpecifics::StatStat { .. } => r_parse_message_3_stat(state, crypto, message_3)?,
        WaitM3MethodSpecifics::SigSig { .. } => r_parse_message_3_sig(state, crypto, message_3)?,
        WaitM3MethodSpecifics::Psk { .. } => return Err(LAKEError::UnsupportedMethod),
    };

    Ok((
        ProcessingM3 {
            method_specifics: parsed.method_specifics,
            y: state.y,
            prk_3e2m: state.prk_3e2m,
            th_3: state.th_3,
            plaintext_3: parsed.plaintext_3,
            ead_3: parsed.ead_3.clone(),
        },
        parsed.id_cred,
        parsed.ead_3,
    ))
}

pub fn r_parse_message_3_with_cred_resolver<F>(
    state: &mut WaitM3,
    crypto: &mut impl Cal,
    message_3: &BufferMessage3,
    resolve_cred_i: F,
) -> Result<(ProcessingM3, IdCred, EadItems), LAKEError>
where
    F: Fn(&IdCred) -> Result<Credential, LAKEError>,
{
    let parsed = match &state.method_specifics {
        WaitM3MethodSpecifics::StatStat { .. } => r_parse_message_3_stat(state, crypto, message_3)?,
        WaitM3MethodSpecifics::SigSig { .. } => r_parse_message_3_sig(state, crypto, message_3)?,
        WaitM3MethodSpecifics::Psk { cred_r } => r_parse_message_3_psk_with_cred_resolver(
            state,
            crypto,
            message_3,
            cred_r,
            resolve_cred_i,
        )?,
    };

    Ok((
        ProcessingM3 {
            method_specifics: parsed.method_specifics,
            y: state.y,
            prk_3e2m: state.prk_3e2m,
            th_3: state.th_3,
            plaintext_3: parsed.plaintext_3,
            ead_3: parsed.ead_3.clone(),
        },
        parsed.id_cred,
        parsed.ead_3,
    ))
}

pub fn r_verify_message_3(
    state: &ProcessingM3,
    crypto: &mut impl Cal,
    valid_cred_i: Credential,
) -> Result<(ProcessedM3, BytesHashLen), LAKEError> {
    let salt_4e3m = compute_salt_4e3m(crypto, &state.prk_3e2m, &state.th_3);

    let verified = match &state.method_specifics {
        ProcessingM3MethodSpecifics::StatStat { mac_3, id_cred_i } => {
            r_verify_message_3_stat(state, crypto, valid_cred_i, *mac_3, id_cred_i, &salt_4e3m)?
        }
        ProcessingM3MethodSpecifics::SigSig {
            signature_3,
            id_cred_i,
        } => r_verify_message_3_sig(state, crypto, valid_cred_i, signature_3, id_cred_i)?,
        ProcessingM3MethodSpecifics::Psk {
            id_cred_psk,
            cred_r,
        } => r_verify_message_3_psk(state, crypto, valid_cred_i, id_cred_psk, cred_r, &salt_4e3m)?,
    };

    let mut prk_out: BytesHashLen = Default::default();
    lake_kdf(
        crypto,
        &verified.prk_4e3m,
        7u8,
        &verified.th_4,
        &mut prk_out,
    );

    let mut prk_exporter = BytesHashLen::default();
    lake_kdf(crypto, &prk_out, 10u8, &[], &mut prk_exporter);

    Ok((
        ProcessedM3 {
            prk_4e3m: verified.prk_4e3m,
            th_4: verified.th_4,
            prk_out,
            prk_exporter,
        },
        prk_out,
    ))
}

pub fn r_prepare_message_4(
    state: &ProcessedM3,
    crypto: &mut impl Cal,
    ead_4: &EadItems,
) -> Result<(Completed, BufferMessage4), LAKEError> {
    // compute ciphertext_4
    let plaintext_4 = encode_plaintext_4(&ead_4)?;
    let message_4 = encrypt_message_4(crypto, &state.prk_4e3m, &state.th_4, &plaintext_4)?;

    Ok((
        Completed {
            prk_out: state.prk_out,
            prk_exporter: state.prk_exporter,
        },
        message_4,
    ))
}

pub fn r_complete_without_message_4(state: &ProcessedM3) -> Result<Completed, LAKEError> {
    Ok(Completed {
        prk_out: state.prk_out,
        prk_exporter: state.prk_exporter,
    })
}

pub fn i_prepare_message_1(
    state: &InitiatorStart,
    crypto: &mut impl Cal,
    c_i: ConnId,
    ead_1: &EadItems,
) -> Result<(WaitM2, BufferMessage1), LAKEError> {
    // Encode message_1 as a sequence of CBOR encoded data items as specified in Section 5.2.1
    let message_1 = encode_message_1(state.method, &state.suites_i, &state.g_x, c_i, &ead_1)?;

    // hash message_1 here to avoid saving the whole message in the state
    let h_message_1 = sha256_digest(crypto, message_1.as_slice());

    Ok((
        WaitM2 {
            method: state.method,
            x: state.x,
            h_message_1,
        },
        message_1,
    ))
}

pub fn i_parse_message_2<'a>(
    state: &WaitM2,
    crypto: &mut impl Cal,
    message_2: &BufferMessage2,
) -> Result<(ProcessingM2, ConnId, ParsedMessage2Details, EadItems), LAKEError> {
    let (g_y, ciphertext_2) = parse_message_2(message_2)?;
    let th_2 = compute_th_2(crypto, &g_y, &state.h_message_1);
    let prk_2e = compute_prk_2e(crypto, &state.x, &g_y, &th_2);
    let plaintext_2 = encrypt_decrypt_ciphertext_2(crypto, &prk_2e, &th_2, &ciphertext_2);

    let decoded = match state.method {
        LAKEMethod::SigSig => i_parse_message_2_sig(&plaintext_2),
        LAKEMethod::StatStat => i_parse_message_2_stat(&plaintext_2),
        LAKEMethod::PSK => i_parse_message_2_psk(&plaintext_2),
        _ => Err(LAKEError::UnsupportedMethod),
    }?;

    Ok((
        ProcessingM2 {
            method_specifics: decoded.method_specifics,
            prk_2e,
            th_2,
            x: state.x,
            g_y,
            plaintext_2,
            c_r: decoded.c_r,
            ead_2: decoded.ead_2.clone(),
        },
        decoded.c_r,
        decoded.parsed_details,
        decoded.ead_2,
    ))
}

pub fn i_verify_message_2<C: Cal>(
    state: &ProcessingM2,
    crypto: &mut C,
    valid_cred_r: Credential,
    i: InitiatorIdentity<C>, // I's private authentication key when required by method
) -> Result<ProcessedM2<C>, LAKEError> {
    // The overall verification flow is shared across methods, but `prk_3e2m`,
    // `th_3`, and `prk_4e3m` still depend on the LAKE method, so the match keeps
    // the method-specific derivation in the child modules and only shares the final
    // `ProcessedM2` assembly here.
    let verified = match (&state.method_specifics, i) {
        (ProcessingM2MethodSpecifics::StatStat { .. }, InitiatorIdentity::StatStat { i }) => {
            i_verify_message_2_stat(state, crypto, valid_cred_r, &i)?
        }
        (ProcessingM2MethodSpecifics::SigSig { .. }, InitiatorIdentity::SigSig { i }) => {
            i_verify_message_2_sig(state, crypto, valid_cred_r, i)?
        }
        (ProcessingM2MethodSpecifics::Psk { .. }, InitiatorIdentity::Psk) => {
            i_verify_message_2_psk(state, crypto, valid_cred_r)?
        }
        // FIXME: it is not an error, but more a lack of agreement between peers.
        _ => return Err(LAKEError::MissingIdentity), // or UnsupportedMethod
    };

    Ok(ProcessedM2 {
        method_specifics: verified.method_specifics,
        prk_3e2m: verified.prk_3e2m,
        prk_4e3m: verified.prk_4e3m,
        th_3: verified.th_3,
    })
}

pub fn i_prepare_message_3<C: Cal>(
    state: &ProcessedM2<C>,
    crypto: &mut C,
    cred_i: Credential,
    cred_transfer: CredentialTransfer,
    ead_3: &EadItems,
) -> Result<(WaitM4, BufferMessage3, BytesHashLen), LAKEError> {
    let prepared = match state.method_specifics {
        ProcessedM2MethodSpecifics::StatStat { .. } => {
            i_prepare_message_3_stat(state, crypto, cred_i, cred_transfer, ead_3)?
        }
        ProcessedM2MethodSpecifics::SigSig { .. } => {
            i_prepare_message_3_sig(state, crypto, cred_i, cred_transfer, ead_3)?
        }
        ProcessedM2MethodSpecifics::Psk { .. } => {
            i_prepare_message_3_psk(state, crypto, cred_i, cred_transfer, ead_3)?
        }
    };

    let mut prk_out: BytesHashLen = Default::default();
    lake_kdf(crypto, &state.prk_4e3m, 7u8, &prepared.th_4, &mut prk_out);

    let mut prk_exporter: BytesHashLen = Default::default();
    lake_kdf(crypto, &prk_out, 10u8, &[], &mut prk_exporter);

    Ok((
        WaitM4 {
            prk_4e3m: state.prk_4e3m,
            th_4: prepared.th_4,
            prk_out,
            prk_exporter,
        },
        prepared.message_3,
        prk_out,
    ))
}

pub fn i_process_message_4(
    state: &mut WaitM4,
    crypto: &mut impl Cal,
    message_4: &BufferMessage4,
) -> Result<(Completed, EadItems), LAKEError> {
    let plaintext_4 = decrypt_message_4(crypto, &state.prk_4e3m, &state.th_4, &message_4)?;
    let decoded_p4_res = decode_plaintext_4(&plaintext_4);

    if let Ok(ead_4) = decoded_p4_res {
        Ok((
            Completed {
                prk_out: state.prk_out,
                prk_exporter: state.prk_exporter,
            },
            ead_4,
        ))
    } else {
        Err(decoded_p4_res.unwrap_err())
    }
}

pub fn i_complete_without_message_4(state: &WaitM4) -> Result<Completed, LAKEError> {
    Ok(Completed {
        prk_out: state.prk_out,
        prk_exporter: state.prk_exporter,
    })
}

fn encode_message_1(
    method: LAKEMethod,
    suites: &LakeBuffer<MAX_SUITES_LEN>,
    g_x: &BytesP256ElemLen,
    c_i: ConnId,
    ead_1: &EadItems,
) -> Result<BufferMessage1, LAKEError> {
    let mut output = BufferMessage1::new();

    output.push(method.into()).unwrap(); // CBOR unsigned int less than 24 is encoded verbatim

    if suites.len() == 1 {
        // only one suite, will be encoded as a single integer
        if suites[0] <= CBOR_UINT_1BYTE {
            output.push(suites[0]).unwrap();
        } else {
            output.push(CBOR_UINT_1BYTE).unwrap();
            output.push(suites[0]).unwrap(); // assume it is smaller than 255, which all suites are
        }
    } else {
        // several suites, will be encoded as an array
        output
            .push(CBOR_MAJOR_ARRAY + (suites.len() as u8))
            .unwrap();
        for &suite in suites.as_slice().iter() {
            if suite <= CBOR_UINT_1BYTE {
                output.push(suite).unwrap();
            } else {
                output.push(CBOR_UINT_1BYTE).unwrap();
                output.push(suite).unwrap();
            }
        }
    };

    output.push(CBOR_BYTE_STRING).unwrap(); // CBOR byte string magic number
    output.push(P256_ELEM_LEN as u8).unwrap(); // length of the byte string
    output.extend_from_slice(&g_x[..]).unwrap();
    output.extend_from_slice(c_i.as_cbor()).unwrap();

    ead_1.encode(&mut output)?;

    Ok(output)
}

fn encode_message_2(g_y: &BytesP256ElemLen, ciphertext_2: &BufferCiphertext2) -> BufferMessage2 {
    let mut output: BufferMessage2 = BufferMessage2::new();

    output.push(CBOR_BYTE_STRING).unwrap();
    output
        .push(P256_ELEM_LEN as u8 + ciphertext_2.len() as u8)
        .unwrap();
    output.extend_from_slice(g_y).unwrap();
    output.extend_from_slice(ciphertext_2.as_slice()).unwrap();

    output
}

fn compute_th_2(
    crypto: &mut impl Cal,
    g_y: &BytesP256ElemLen,
    h_message_1: &BytesHashLen,
) -> BytesHashLen {
    // Whether this makes sense to build as a whole on the stack and then hash or feed into a
    // hasher is probably a stack-size-vs-flash-size trade-off, which has yet to be evaluated.
    let mut message = [0x00; 4 + P256_ELEM_LEN + SHA256_DIGEST_LEN];
    message[0] = CBOR_BYTE_STRING;
    message[1] = P256_ELEM_LEN as u8;
    message[2..2 + P256_ELEM_LEN].copy_from_slice(g_y);
    message[2 + P256_ELEM_LEN] = CBOR_BYTE_STRING;
    message[3 + P256_ELEM_LEN] = SHA256_DIGEST_LEN as u8;
    message[4 + P256_ELEM_LEN..4 + P256_ELEM_LEN + SHA256_DIGEST_LEN]
        .copy_from_slice(&h_message_1[..]);

    sha256_digest(crypto, message.as_slice())
}

fn compute_th_3(
    crypto: &mut impl Cal,
    th_2: &BytesHashLen,
    plaintext_2: &BufferPlaintext2,
    // `cred_r` is only included for STATSTAT method where TH_3 is computed over
    // TH_2 || plaintext_2 || CRED_R; PSK omits it.
    cred_r: Option<&[u8]>,
) -> BytesHashLen {
    let mut hash = Sha256::new(crypto);

    hash.update(&[CBOR_BYTE_STRING, th_2.len() as u8]);
    hash.update(th_2);

    hash.update(plaintext_2.as_slice());
    if let Some(cred_r) = cred_r {
        hash.update(cred_r);
    }

    hash.finalize()
}

// TH_4 depends on the LAKE method: STAT uses plaintext_3 directly, while
// PSK uses the tuple ID_CRED_PSK || EAD_3 || CRED_I || CRED_R. We model
// these as enum variants to keep the method-specific inputs explicit.
enum Th4Input<'a> {
    Stat {
        plaintext_3: &'a BufferPlaintext3,
    },
    Psk {
        id_cred: &'a [u8],
        cred_r: &'a [u8],
        ead_3: &'a EadItems,
    },
}
fn compute_th_4(
    crypto: &mut impl Cal,
    th_3: &BytesHashLen,
    cred_i: &[u8],
    input: Th4Input<'_>,
) -> Result<BytesHashLen, LAKEError> {
    let mut hash = Sha256::new(crypto);

    hash.update(&[CBOR_BYTE_STRING, th_3.len() as u8]);
    hash.update(th_3);

    match input {
        Th4Input::Psk {
            id_cred,
            cred_r,
            ead_3,
        } => {
            // TH_3 || ID_CRED_PSK || EAD_3 || CRED_I || CRED_R
            hash.update(id_cred);
            // Hashed item by item: EAD_3 from a received message_3 may exceed
            // MAX_EAD_LEN in total.
            for ead_item in ead_3 {
                hash.update(ead_item.encode()?.as_slice());
            }
            hash.update(cred_i);
            hash.update(cred_r);
        }
        Th4Input::Stat { plaintext_3 } => {
            hash.update(plaintext_3.as_slice());
            hash.update(cred_i);
        }
    }

    Ok(hash.finalize())
}

// TODO: consider moving this to a new 'lake crypto primitives' module
fn lake_kdf(
    crypto: &mut impl Cal,
    prk: &BytesHashLen,
    label: u8,
    context: &[u8],
    result: &mut [u8],
) {
    let info = encode_info(label, context, result.len());

    hkdf_expand(crypto, prk, info.as_slice(), result);
}

/// Variant of [`lake_kdf`] that returns a filled fixed-size buffer.
///
/// This is a dedicated function because there's a whole lot of users of [`lake_kdf`] that just
/// create a buffer, fill it and return it -- so this function does that.
#[inline]
fn lake_kdf_owned<const N: usize>(
    crypto: &mut impl Cal,
    prk: &BytesHashLen,
    label: u8,
    context: &[u8],
) -> [u8; N] {
    let mut result = [0; N];
    lake_kdf(crypto, prk, label, context, &mut result);
    result
}

fn encode_plaintext_3(
    stat_fields: Option<(&[u8], &SignatureOrMac)>,
    ead_3: &EadItems,
) -> Result<BufferPlaintext3, LAKEError> {
    let mut plaintext_3 = match stat_fields {
        Some((id_cred_i, sig_or_mac_3)) => {
            let sig_or_mac_3 = sig_or_mac_3.as_slice();
            let mut plaintext_3 =
                BufferPlaintext3::new_from_slice(id_cred_i).or(Err(LAKEError::EncodingError))?;
            encode_bstr_header(&mut plaintext_3, sig_or_mac_3.len())?;
            plaintext_3
                .extend_from_slice(sig_or_mac_3)
                .or(Err(LAKEError::EncodingError))?;
            plaintext_3
        }
        None => BufferPlaintext3::new(),
    };

    ead_3.encode(&mut plaintext_3)?;
    Ok(plaintext_3)
}

fn encode_plaintext_4(ead_4: &EadItems) -> Result<BufferPlaintext4, LAKEError> {
    let mut plaintext_4: BufferPlaintext4 = BufferPlaintext4::new();

    ead_4.encode(&mut plaintext_4)?;

    Ok(plaintext_4)
}

fn build_external_aad(
    th_3: &[u8],
    psk_fields: Option<(&[u8], &[u8], &[u8])>,
) -> Result<LakeBuffer<MAX_BUFFER_LEN>, LAKEError> {
    match psk_fields {
        None => {
            let mut buf = LakeBuffer::<MAX_BUFFER_LEN>::new();
            buf.extend_from_slice(th_3)
                .map_err(|_| LAKEError::EncodingError)?;
            Ok(buf)
        }
        Some((id_cred, cred_i, cred_r)) => {
            let mut buf = LakeBuffer::<MAX_BUFFER_LEN>::new();

            buf.extend_from_slice(id_cred)
                .map_err(|_| LAKEError::EncodingError)?;

            encode_bstr_header(&mut buf, th_3.len())?;
            buf.extend_from_slice(th_3)
                .map_err(|_| LAKEError::EncodingError)?;

            buf.extend_from_slice(cred_i)
                .map_err(|_| LAKEError::EncodingError)?;
            buf.extend_from_slice(cred_r)
                .map_err(|_| LAKEError::EncodingError)?;

            Ok(buf)
        }
    }
}

// FIXME: The encoded Enc_structure is no longer a fixed-size array because the
// external_aad depends on the LAKE method, so we return a `LakeBuffer`.
fn encode_enc_structure(external_aad: &[u8]) -> Result<LakeBuffer<MAX_BUFFER_LEN>, LAKEError> {
    let encrypt0 = b"Encrypt0";
    let mut enc_structure = LakeBuffer::<MAX_BUFFER_LEN>::new();

    // CBOR array of 3 elements
    enc_structure
        .push(CBOR_MAJOR_ARRAY | 3)
        .map_err(|_| LAKEError::EncodingError)?;

    // "Encrypt0" text string
    enc_structure
        .push(CBOR_MAJOR_TEXT_STRING | encrypt0.len() as u8)
        .map_err(|_| LAKEError::EncodingError)?;
    enc_structure
        .extend_from_slice(encrypt0)
        .map_err(|_| LAKEError::EncodingError)?;

    // protected field: zero-length byte string
    enc_structure
        .push(CBOR_MAJOR_BYTE_STRING | 0)
        .map_err(|_| LAKEError::EncodingError)?;

    // external_aad field
    encode_bstr_header(&mut enc_structure, external_aad.len())?;
    enc_structure
        .extend_from_slice(external_aad)
        .map_err(|_| LAKEError::EncodingError)?;

    Ok(enc_structure)
}

const SIGNATURE1: &[u8] = b"Signature1";
const MAX_SIG_STRUCTURE_LEN: usize =
    1 + (1 + SIGNATURE1.len()) + 3 + 3 + MAX_KDF_CONTEXT_LEN + (2 + MAC_LENGTH_SIG);

fn encode_sig_structure(
    id_cred: &[u8],
    th: &BytesHashLen,
    cred: &[u8],
    ead: &EadItems,
    mac: &[u8],
) -> Result<LakeBuffer<MAX_SIG_STRUCTURE_LEN>, LAKEError> {
    let mut sig_structure = LakeBuffer::<MAX_SIG_STRUCTURE_LEN>::new();

    sig_structure
        .push(CBOR_MAJOR_ARRAY | 4)
        .map_err(|_| LAKEError::EncodingError)?;

    sig_structure
        .push(CBOR_MAJOR_TEXT_STRING | SIGNATURE1.len() as u8)
        .map_err(|_| LAKEError::EncodingError)?;
    sig_structure
        .extend_from_slice(SIGNATURE1)
        .map_err(|_| LAKEError::EncodingError)?;

    encode_bstr_header(&mut sig_structure, id_cred.len())?;
    sig_structure
        .extend_from_slice(id_cred)
        .map_err(|_| LAKEError::EncodingError)?;

    let external_aad = encode_kdf_context(None, &[], th, cred, ead)?;
    encode_bstr_header(&mut sig_structure, external_aad.len())?;
    sig_structure
        .extend_from_slice(external_aad.as_slice())
        .map_err(|_| LAKEError::EncodingError)?;

    encode_bstr_header(&mut sig_structure, mac.len())?;
    sig_structure
        .extend_from_slice(mac)
        .map_err(|_| LAKEError::EncodingError)?;

    Ok(sig_structure)
}

fn encode_bstr_header<const N: usize>(
    buf: &mut LakeBuffer<N>,
    len: usize,
) -> Result<(), LAKEError> {
    if len <= 23 {
        buf.push(CBOR_MAJOR_BYTE_STRING | len as u8)
            .map_err(|_| LAKEError::EncodingError)?;
    } else if len <= u8::MAX as usize {
        buf.push(0x58).map_err(|_| LAKEError::EncodingError)?;
        buf.push(len as u8).map_err(|_| LAKEError::EncodingError)?;
    } else if len <= u16::MAX as usize {
        buf.push(0x59).map_err(|_| LAKEError::EncodingError)?;
        buf.extend_from_slice(&(len as u16).to_be_bytes())
            .map_err(|_| LAKEError::EncodingError)?;
    } else {
        return Err(LAKEError::EncodingError);
    }
    Ok(())
}

fn compute_k_3_iv_3(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    th_3: &BytesHashLen,
) -> (BytesCcmKeyLen, BytesCcmIvLen) {
    // K_3 = LAKE-KDF( PRK_3e2m, 3, TH_3,      key_length )
    let k_3: BytesCcmKeyLen = lake_kdf_owned(crypto, prk_3e2m, 3u8, th_3);

    // IV_3 = LAKE-KDF( PRK_3e2m, 4, TH_3,      iv_length )
    let iv_3: BytesCcmIvLen = lake_kdf_owned(crypto, prk_3e2m, 4u8, th_3);

    (k_3, iv_3)
}

fn compute_k_4_iv_4(
    crypto: &mut impl Cal,
    prk_4e3m: &BytesHashLen,
    th_4: &BytesHashLen,
) -> (BytesCcmKeyLen, BytesCcmIvLen) {
    // K_4 = LAKE-KDF( PRK_4e3m, ?? , TH_4,      key_length )
    let k_4: BytesCcmKeyLen = lake_kdf_owned(
        crypto, prk_4e3m, 8u8, // FIXME
        th_4,
    );

    // IV_3 = LAKE-KDF( PRK_4e3m, ?? , TH_4,      iv_length )
    let iv_4: BytesCcmIvLen = lake_kdf_owned(crypto, prk_4e3m, 9u8, th_4);

    (k_4, iv_4)
}

// calculates ciphertext_3 wrapped in a cbor byte string
fn encrypt_message_3(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    th_3: &BytesHashLen,
    plaintext_3: &BufferPlaintext3,
    psk_fields: Option<(&[u8], &[u8], &[u8])>,
) -> Result<BufferMessage3, LAKEError> {
    let mut output: BufferMessage3 = BufferMessage3::new();
    let bytestring_length = plaintext_3.len() + AES_CCM_TAG_LEN;
    // FIXME: Reuse CBOR encoder
    if bytestring_length < 24 {
        output
            .push(CBOR_MAJOR_BYTE_STRING | (bytestring_length) as u8)
            .map_err(|_| LAKEError::EncodingError)?;
    } else {
        // FIXME: Assumes we don't exceed 256 bytes which is the current buffer size
        output
            .push(CBOR_MAJOR_BYTE_STRING | 24)
            .map_err(|_| LAKEError::EncodingError)?;
        output
            .push(bytestring_length as _)
            .map_err(|_| LAKEError::EncodingError)?;
    };

    // FIXME: Make the function fallible, especially with the prospect of algorithm agility
    assert!(
        output.len() + bytestring_length <= MAX_MESSAGE_SIZE_LEN,
        "Tried to encode a message that is too large."
    );

    let external_aad = build_external_aad(th_3, psk_fields)?;
    let enc_structure = encode_enc_structure(external_aad.as_slice())?;
    let (k_3, iv_3) = compute_k_3_iv_3(crypto, prk_3e2m, th_3);

    let ciphertext_3: BufferCiphertext3 = aes_ccm_encrypt(
        crypto,
        &k_3,
        &iv_3,
        &enc_structure.as_slice()[..enc_structure.len()],
        plaintext_3.as_slice(),
    );

    output
        .extend_from_slice(ciphertext_3.as_slice())
        .map_err(|_| LAKEError::EncodingError)?;

    Ok(output)
}

fn decrypt_message_3(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    th_3: &BytesHashLen,
    message_3: &BufferMessage3,
    psk_fields: Option<(&[u8], &[u8], &[u8])>,
) -> Result<BufferPlaintext3, LAKEError> {
    let ciphertext_3 = parse_bstr_message(message_3)?;
    // `ciphertext_3` borrows from `BufferMessage3`, which is bounded by `MAX_MESSAGE_SIZE_LEN`.
    // Once the AEAD tag is accounted for, the plaintext necessarily fits the `N =
    // MAX_MESSAGE_SIZE_LEN` decrypt output buffer, so only the lower bound needs checking here.
    if ciphertext_3.len() < AES_CCM_TAG_LEN {
        return Err(LAKEError::ParsingError);
    }

    let (k_3, iv_3) = compute_k_3_iv_3(crypto, prk_3e2m, th_3);
    let external_aad = build_external_aad(th_3, psk_fields)?;
    let enc_structure = encode_enc_structure(external_aad.as_slice())?;

    aes_ccm_decrypt(
        crypto,
        &k_3,
        &iv_3,
        &enc_structure.as_slice()[..enc_structure.len()],
        ciphertext_3,
    )
}

fn encrypt_message_4(
    crypto: &mut impl Cal,
    prk_4e3m: &BytesHashLen,
    th_4: &BytesHashLen,
    plaintext_4: &BufferPlaintext4,
) -> Result<BufferMessage4, LAKEError> {
    let mut output: BufferMessage4 = BufferMessage4::new();
    let bytestring_length = plaintext_4.len() + AES_CCM_TAG_LEN;
    // FIXME: Reuse CBOR encoder
    if bytestring_length < 24 {
        output
            .push(CBOR_MAJOR_BYTE_STRING | (bytestring_length) as u8)
            .map_err(|_| LAKEError::EncodingError)?;
    } else {
        // FIXME: Assumes we don't exceed 256 bytes which is the current buffer size
        output
            .push(CBOR_MAJOR_BYTE_STRING | 24)
            .map_err(|_| LAKEError::EncodingError)?;
        output
            .push(bytestring_length as _)
            .map_err(|_| LAKEError::EncodingError)?;
    };
    // FIXME: Make the function fallible, especially with the prospect of algorithm agility

    let enc_structure = encode_enc_structure(th_4)?;

    let (k_4, iv_4) = compute_k_4_iv_4(crypto, prk_4e3m, th_4);

    let ciphertext_4: BufferCiphertext4 = aes_ccm_encrypt(
        crypto,
        &k_4,
        &iv_4,
        &enc_structure.as_slice()[..enc_structure.len()],
        plaintext_4.as_slice(),
    );

    output
        .extend_from_slice(ciphertext_4.as_slice())
        .map_err(|_| LAKEError::EncodingError)?;

    Ok(output)
}

fn decrypt_message_4(
    crypto: &mut impl Cal,
    prk_4e3m: &BytesHashLen,
    th_4: &BytesHashLen,
    message_4: &BufferMessage4,
) -> Result<BufferPlaintext4, LAKEError> {
    let ciphertext_4 = parse_bstr_message(message_4)?;
    // See the note in `decrypt_message_3`: the ciphertext is bounded by `MAX_MESSAGE_SIZE_LEN`, so
    // the plaintext cannot exceed the decrypt output buffer.
    if ciphertext_4.len() < AES_CCM_TAG_LEN {
        return Err(LAKEError::ParsingError);
    }

    let (k_4, iv_4) = compute_k_4_iv_4(crypto, prk_4e3m, th_4);

    let enc_structure = encode_enc_structure(th_4)?;

    aes_ccm_decrypt(
        crypto,
        &k_4,
        &iv_4,
        &enc_structure.as_slice()[..enc_structure.len()],
        ciphertext_4,
    )
}

// output must hold id_cred.len() + cred.len()
fn encode_kdf_context(
    c_r: Option<ConnId>, // only present for MAC_2
    id_cred: &[u8],
    th: &BytesHashLen,
    cred: &[u8],
    ead: &EadItems,
) -> Result<BufferContext, LAKEError> {
    // encode context in line
    // assumes ID_CRED_R and CRED_R are already CBOR-encoded (and also EAD)
    let mut output = BufferContext::new();

    if let Some(c_r) = c_r {
        output
            .extend_from_slice(c_r.as_cbor())
            .map_err(|_| LAKEError::EncodingError)?;
    }
    output
        .extend_from_slice(id_cred)
        .map_err(|_| LAKEError::EncodingError)?;
    output
        .push(CBOR_BYTE_STRING)
        .map_err(|_| LAKEError::EncodingError)?;
    output
        .push(SHA256_DIGEST_LEN as u8)
        .map_err(|_| LAKEError::EncodingError)?;
    output
        .extend_from_slice(th)
        .map_err(|_| LAKEError::EncodingError)?;
    output
        .extend_from_slice(cred)
        .map_err(|_| LAKEError::EncodingError)?;

    // NOTE: this re-encoding could be avoided by passing just a reference to ead in the decrypted plaintext
    ead.encode(&mut output)?;

    Ok(output)
}

fn compute_mac_3<const N: usize>(
    crypto: &mut impl Cal,
    prk_4e3m: &BytesHashLen,
    th_3: &BytesHashLen,
    id_cred_i: &[u8],
    cred_i: &[u8],
    ead_3: &EadItems,
) -> Result<[u8; N], LAKEError> {
    const {
        assert!(
            N == MAC_LENGTH_3 || N == MAC_LENGTH_SIG,
            "mac length must be mac_length_3 or the hash length"
        )
    };
    // MAC_3 = LAKE-KDF( PRK_4e3m, 6, context_3, mac_length_3 )
    let context = encode_kdf_context(None, id_cred_i, th_3, cred_i, ead_3)?;

    // compute mac_3
    Ok(lake_kdf_owned(
        crypto,
        prk_4e3m,
        6u8, // registered label for "MAC_3"
        context.as_slice(),
    ))
}

fn compute_mac_2<const N: usize>(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    c_r: ConnId,
    id_cred_r: &[u8],
    cred_r: &[u8],
    th_2: &BytesHashLen,
    ead_2: &EadItems,
) -> Result<[u8; N], LAKEError> {
    const {
        assert!(
            N == MAC_LENGTH_2 || N == MAC_LENGTH_SIG,
            "mac length must be mac_length_2 or the hash length"
        )
    };
    // compute MAC_2
    let context = encode_kdf_context(Some(c_r), id_cred_r, th_2, cred_r, ead_2)?;

    // MAC_2 = LAKE-KDF( PRK_3e2m, 2, context_2, mac_length_2 )
    Ok(lake_kdf_owned(crypto, prk_3e2m, 2_u8, context.as_slice()))
}

fn encode_plaintext_2(
    c_r: ConnId,
    stat_fields: Option<(&[u8], &SignatureOrMac)>,
    ead_2: &EadItems,
) -> Result<BufferPlaintext2, LAKEError> {
    let mut plaintext_2: BufferPlaintext2 = BufferPlaintext2::new();
    let c_r = c_r.as_cbor();

    plaintext_2
        .extend_from_slice(c_r)
        .or(Err(LAKEError::EncodingError))?;

    if let Some((id_cred_r, sig_or_mac_2)) = stat_fields {
        let sig_or_mac_2 = sig_or_mac_2.as_slice();
        plaintext_2
            .extend_from_slice(id_cred_r)
            .or(Err(LAKEError::EncodingError))?;

        encode_bstr_header(&mut plaintext_2, sig_or_mac_2.len())?;
        plaintext_2
            .extend_from_slice(sig_or_mac_2)
            .or(Err(LAKEError::EncodingError))?;
    }

    // Encode optional EAD_2
    ead_2.encode(&mut plaintext_2)?;

    Ok(plaintext_2)
}

fn encode_ciphertext_3a(ciphertext: LakeMessageBuffer) -> Result<BufferCiphertext3, LAKEError> {
    let mut ciphertext_3a: BufferCiphertext3 = BufferCiphertext3::new();
    // plaintext_3a: P = ( ID_CRED_PSK / bstr / int )
    encode_bstr_header(&mut ciphertext_3a, ciphertext.len())?;
    ciphertext_3a
        .extend_from_slice(ciphertext.as_slice())
        .map_err(|_| LAKEError::EncodingError)?;

    Ok(ciphertext_3a)
}

/// Apply the XOR base encryption for ciphertext_2 in place. This will decrypt (or decrypt) the bytes
/// in the ciphertext_2 argument (which may alternatively contain plaintext), returning the cipher
/// (or plain-)text.
fn encrypt_decrypt_ciphertext_2(
    crypto: &mut impl Cal,
    prk_2e: &BytesHashLen,
    th_2: &BytesHashLen,
    ciphertext_2: &BufferCiphertext2,
) -> BufferCiphertext2 {
    // KEYSTREAM_2 = LAKE-KDF( PRK_2e,   0, TH_2,      plaintext_length )
    let mut keystream_2 = BufferCiphertext2::new();
    let range = keystream_2.extend_reserve(ciphertext_2.len()).unwrap();
    // FIXME can we do this w/o having a full message on the stack?
    #[allow(deprecated, reason = "using extend_reserve")]
    lake_kdf(crypto, prk_2e, 0u8, th_2, &mut keystream_2.content[range]);

    let mut result = BufferCiphertext2::default();
    for i in 0..ciphertext_2.len() {
        result.push(ciphertext_2[i] ^ keystream_2[i]).unwrap();
    }

    result
}
fn encrypt_decrypt_ciphertext_3a(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    th_3: &BytesHashLen,
    ciphertext_3a: &BufferCiphertext2,
) -> BufferCiphertext2 {
    // KEYSTREAM_3 = LAKE-KDF( PRK_2e,   0, TH_2,      plaintext_length )
    let mut keystream_3 = BufferCiphertext3::new();
    let range = keystream_3.extend_reserve(ciphertext_3a.len()).unwrap();
    #[allow(deprecated, reason = "using extend_reserve")]
    lake_kdf(
        crypto,
        prk_3e2m,
        12u8,
        th_3,
        &mut keystream_3.content[range],
    );

    let mut result = BufferCiphertext2::default();
    for i in 0..ciphertext_3a.len() {
        result.push(ciphertext_3a[i] ^ keystream_3[i]).unwrap();
    }

    result
}

fn compute_salt_4e3m(
    crypto: &mut impl Cal,
    prk_3e2m: &BytesHashLen,
    th_3: &BytesHashLen,
) -> BytesHashLen {
    lake_kdf_owned(crypto, prk_3e2m, 5u8, th_3)
}

fn compute_prk_4e3m(
    crypto: &mut impl Cal,
    salt_4e3m: &BytesHashLen,
    i: &BytesP256ElemLen,
    g_y: &BytesP256ElemLen,
) -> BytesHashLen {
    // compute g_rx from static R's public key and private ephemeral key
    let g_iy = p256_ecdh(crypto, i, g_y);

    hkdf_extract(crypto, salt_4e3m, &g_iy)
}

fn compute_prk_4e3m_psk(
    crypto: &mut impl Cal,
    salt_4e3m: &BytesHashLen,
    cred: &BufferPsk,
) -> BytesHashLen {
    hkdf_extract(crypto, salt_4e3m, cred.as_slice())
}

fn compute_salt_3e2m(
    crypto: &mut impl Cal,
    prk_2e: &BytesHashLen,
    th_2: &BytesHashLen,
) -> BytesHashLen {
    lake_kdf_owned(crypto, prk_2e, 1u8, th_2)
}

fn compute_prk_3e2m(
    crypto: &mut impl Cal,
    salt_3e2m: &BytesHashLen,
    x: &BytesP256ElemLen,
    g_r: &BytesP256ElemLen,
) -> BytesHashLen {
    // compute g_rx from static R's public key and private ephemeral key
    let g_rx = p256_ecdh(crypto, x, g_r);

    hkdf_extract(crypto, salt_3e2m, &g_rx)
}

fn compute_prk_2e(
    crypto: &mut impl Cal,
    x: &BytesP256ElemLen,
    g_y: &BytesP256ElemLen,
    th_2: &BytesHashLen,
) -> BytesHashLen {
    // compute the shared secret
    let g_xy = p256_ecdh(crypto, x, g_y);
    // compute prk_2e as PRK_2e = HMAC-SHA-256( salt, G_XY )

    hkdf_extract(crypto, th_2, &g_xy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexlit::hex;
    use lakers_crypto::default_crypto;
    use lakers_shared::{
        decode_plaintext_2, decode_plaintext_3, parse_eads, parse_message_3, parse_suites_i,
        BytesMac2, BytesMac3, CBORDecoder, EADItem, MAX_EAD_LEN, MAX_KDF_CONTEXT_LEN,
    };
    // test vectors (TV)

    // LAKE-PSK
    const METHOD_PSK_TV: LAKEMethod = LAKEMethod::PSK; //0x04;
    const SUITES_I_PSK_TV: LakeBuffer<MAX_SUITES_LEN> = LakeBuffer::new_from_array(&hex!("02"));
    // === Initiator ephemeral private key X ===
    const X_PSK_TV: BytesP256ElemLen =
        hex!("09972dfef1eaab926ec96e8005fed29f70ffbf4e361c3a061a7acdb5170c10e5");
    // === Initiator ephemeral public key G_X ===
    const G_X_PSK_TV: BytesP256ElemLen =
        hex!("7ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db");
    // === Connection identifier C_I ===
    #[allow(deprecated)]
    const C_I_PSK_TV: ConnId = ConnId::from_int_raw(0x0A);
    // === Message 1 ===
    const MESSAGE_1_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "040258207ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db0a"
    ));
    // === Responder ephemeral private key Y ===
    const Y_PSK_TV: BytesP256ElemLen =
        hex!("1e1c8f2df1aa7110b39f33ba5ea8dccf31411eb33d4f9a094cf65192d335a7a3");
    // === Responder ephemeral public key G_Y ===
    const G_Y_PSK_TV: BytesP256ElemLen =
        hex!("ed156a6243e0afec9efb-aabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83");
    // === Connection identifier C_R ===
    #[allow(deprecated)]
    const C_R_PSK_TV: ConnId = ConnId::from_int_raw(0x05);
    // === H(message_1) raw ===
    const H_MESSAGE_1_PSK_TV: BytesHashLen =
        hex!("19cc2d2a957edd80109042fde6cc20c24b6a34bc21c6d49fea895d4c7592340e");
    // === H(message_1) CBOR (for completeness) ===
    const _H_MESSAGE_1_CBOR_PSK_TV: LakeBuffer<34> = LakeBuffer::new_from_array(&hex!(
        "582019cc2d2a957edd80109042fde6cc20c24b6a34bc21c6d49fea895d4c7592340e"
    ));
    // === TH_2 raw ===
    const TH_2_PSK_TV: BytesHashLen =
        hex!("5b4834ae630a8a0ed0b0c6f36642604d016478c4bc8187bb764dd40f2bee3dde");
    // === TH_2 CBOR ===
    const _TH_2_CBOR_PSK_TV: LakeBuffer<34> = LakeBuffer::new_from_array(&hex!(
        "58205b4834ae630a8a0ed0b0c6f36642604d016478c4bc8187bb764dd40f2bee3dde"
    ));
    // === G_XY (ECDH shared secret) ===
    const G_XY_PSK_TV: BytesP256ElemLen =
        hex!("2f4a799a5ab0c567220cb67208e6cf8f4ca5fe385d1b11fd9a573d4160f3b0b2");
    // === PRK_2e ===
    const PRK_2E_PSK_TV: BytesP256ElemLen =
        hex!("d039d6c3cf35eca0cdf819e32579c77e1f303efcc43620509948a9fd47fbd929");
    // === PRK_3e2m ===
    const PRK_3E2M_PSK_TV: BytesP256ElemLen =
        hex!("d039d6c3cf35eca0cdf819e32579c77e1f303efcc43620509948a9fd47fbd929");
    // === KEYSTREAM_2A ===
    const _KEYSTREAM_2_PSK_TV: [u8; MESSAGE_2_PSK_TV.len() - P256_ELEM_LEN - 2] = hex!("ec");
    // === PLAINTEXT_2A ===
    const PLAINTEXT_2_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("05"));
    // === CIPHERTEXT_2B ===
    const CIPHERTEXT_2_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("e9"));
    // === message_2 ===
    const MESSAGE_2_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "5821ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83e9"
    ));
    // === SALT_4e3m ===
    const SALT_4E3M_PSK_TV: BytesHashLen =
        hex!("ede07612148319eb725952712a542c2097610a139c4a141c8ec57a5f62e5e9dd");
    // === PSK (16 bytes) ===
    const PSK_TV: [u8; 16] = hex!("50930ff462a77a3540cf546325dea214");
    // === PRK_4e3m ===
    const PRK_4E3M_PSK_TV: BytesP256ElemLen =
        hex!("c62cc04f55d008cfeb8a681e8463fddd a2ff6c a84b9ed6116c865cd81e062460");
    // === TH_3 ===
    const TH_3_PSK_TV: BytesHashLen =
        hex!("386a9d052b255992eee5ffb594347d327418a2ea5183486c0c9e20426e0bca2f");
    // === ID_CRED_PSK ===
    const ID_CRED_PSK_TV: [u8; 1] = hex!("10");
    // === CRED_I ===
    const CRED_I_PSK_TV: [u8; 39] =
        hex!("a20269696e69746961746f7208a101A30104024110205050930ff462a77a3540cf546325dea214");
    // === CRED_R ===
    const CRED_R_PSK_TV: [u8; 39] =
        hex!("a20269726573706f6e64657208a101a30104024110205050930ff462a77a3540cf546325dea214");
    // === K_3 (16 bytes) ===
    const _K_3_PSK_TV: BytesCcmKeyLen = hex!("966a579cea26ca3ceb442ac727eab232");
    // === IV_3 (13 bytes) ===
    const _IV_3_PSK_TV: BytesCcmIvLen = hex!("5bf1ad0e4ffb9676d78df23f6e");
    const PLAINTEXT_3B_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(""));
    // === CIPHERTEXT_3B (9 bytes) ===
    const CIPHERTEXT_3B_PSK_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("487f34496f3f69c288"));
    // === KEYSTREAM_3A (10 bytes) ===
    const _KEYSTREAM_3A_PSK_TV: [u8; _MESSAGE_3_PSK_TV.len() - 1] = hex!("03e5d1571bbc9332471b");
    // === PLAINTEXT_3A (10 bytes) ===
    const PLAINTEXT_3A_PSK_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("10487f34496f3f69c288"));
    // === CIPHERTEXT_3A (10 bytes) ===
    const CIPHERTEXT_3A_PSK_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("13adae6352d3ac5b8593"));
    // === message_3 (11 bytes) ===
    const _MESSAGE_3_PSK_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("4a13adae6352d3ac5b8593"));
    // === TH_4 ===
    const TH_4_PSK_TV: BytesHashLen =
        hex!("11481b9afef95c679a52038217eedd0e0ce08faa865bdc825511ca6dc3919413");
    // === K_4 (16 bytes) ===
    const K_4_PSK_TV: BytesCcmKeyLen = hex!("bcab1df0138dc05c885fd371e950c67f");
    // === IV_4 (13 bytes) ===
    const IV_4_PSK_TV: BytesCcmIvLen = hex!("411134d0e0c508d95da7c3acdc");
    const PLAINTEXT_4_PSK_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(""));
    // === message_4 (9 bytes) ===
    const MESSAGE_4_PSK_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("488add93db404859f9"));
    // === PRK_out ===
    const PRK_OUT_PSK_TV: BytesHashLen =
        hex!("bba6ded3b038d2323774d89214a513a24916f042296c7c729cd1a67b436fb414");
    // === PRK_exporter ===
    const PRK_EXPORTER_PSK_TV: BytesHashLen =
        hex!("2fcd08c0c01077c6d6486b9f9b677020e8d68f04bcdcce715dd277ed25931bef");
    const _ENC_STRUCURE_MESSAGE_3: LakeBuffer<MAX_BUFFER_LEN> = LakeBuffer::new_from_array(&hex!(
        "8368456e637279707430405871105820386a9d052b255992eee5ffb594347d327418a2ea5183486c0c9e204
        26e0bca2fa20269696e69746961746f7208a101a30104024110205050930ff462a77a3540cf546325dea214a
        20269726573706f6e64657208a101a30104024110205050930ff462a77a3540cf546325dea214"
    ));

    // STAT-STAT METHOD
    // message_1 (first_time)
    const METHOD_TV_FIRST_TIME: LAKEMethod = LAKEMethod::StatStat;
    const SUITES_I_TV_FIRST_TIME: LakeBuffer<MAX_SUITES_LEN> =
        LakeBuffer::new_from_array(&hex!("06"));
    const G_X_TV_FIRST_TIME: BytesP256ElemLen =
        hex!("741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa9");
    #[allow(deprecated)]
    const C_I_TV_FIRST_TIME: ConnId = ConnId::from_int_raw(0x0e);
    const MESSAGE_1_TV_FIRST_TIME: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "03065820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"
    ));

    // message_1 (second time)
    const METHOD_TV: LAKEMethod = LAKEMethod::StatStat;
    // manually modified test vector to include a single supported cipher suite
    const SUITES_I_TV: LakeBuffer<MAX_SUITES_LEN> = LakeBuffer::new_from_array(&hex!("0602"));
    const G_X_TV: BytesP256ElemLen =
        hex!("8af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b6");
    #[allow(deprecated)]
    const C_I_TV: ConnId = ConnId::from_int_raw(0x37);
    const MESSAGE_1_TV: BufferMessage1 = LakeBuffer::new_from_array(&hex!(
        "0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b637"
    ));
    // below are a few truncated messages for the purpose of testing cipher suites
    // message with one cipher suite (23..=255)
    const MESSAGE_1_TV_SUITE_ONLY_A: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("031818"));
    // message with an array having two cipher suites with small values (0..=23)
    const MESSAGE_1_TV_SUITE_ONLY_B: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("03820201"));
    // message with an array having two cipher suites, where one is a large value (23..=255)
    const MESSAGE_1_TV_SUITE_ONLY_C: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("0382021819"));
    // message with an array having too many cipher suites (more than 9)
    const MESSAGE_1_TV_SUITE_ONLY_ERR: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("038A02020202020202020202"));
    const EAD_DUMMY_LABEL_TV: u16 = 0x01;
    const EAD_DUMMY_VALUE_TV: &[u8] = &hex!("cccccc");
    const EAD_DUMMY_CRITICAL_TV: LakeBuffer<MAX_EAD_LEN> =
        LakeBuffer::new_from_array(&hex!("2043cccccc"));
    const MESSAGE_1_WITH_DUMMY_EAD_NO_VALUE_TV: LakeMessageBuffer = LakeBuffer::new_from_array(
        &hex!("0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b63701"),
    );
    const MESSAGE_1_WITH_DUMMY_EAD_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b6370143cccccc"
    ));
    const MESSAGE_1_WITH_DUMMY_CRITICAL_EAD_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b6372043cccccc"));
    const MESSAGE_1_WITH_TWO_EADS: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b6370143cccccc2043cccccc"));
    const G_Y_TV: BytesP256ElemLen =
        hex!("419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d5");
    #[allow(deprecated)]
    const C_R_TV: ConnId = ConnId::from_int_raw(0x27);
    const MESSAGE_2_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("582b419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d59862a1eef9e0e7e1886fcd"));
    const CIPHERTEXT_2_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("9862a1eef9e0e7e1886fcd"));
    const H_MESSAGE_1_TV: BytesHashLen =
        hex!("ca02cabda5a8902749b42f711050bb4dbd52153e87527594b39f50cdf019888c");
    const TH_2_TV: BytesHashLen =
        hex!("356efd53771425e008f3fe3a86c83ff4c6b16e57028ff39d5236c182b202084b");
    const TH_3_TV: BytesHashLen =
        hex!("adaf67a78a4bcc91e018f8882762a722000b2507039df0bc1bbf0c161bb3155c");
    const TH_4_TV: BytesHashLen =
        hex!("c902b1e3a4326c93c5551f5f3aa6c5ecc0246806765612e52b5d99e6059d6b6e");
    const PRK_2E_TV: BytesP256ElemLen =
        hex!("5aa0d69f3e3d1e0c479f0b8a486690c9802630c3466b1dc92371c982563170b5");
    const CIPHERTEXT_2_LEN_TV: usize = MESSAGE_2_TV.len() - P256_ELEM_LEN - 2;
    const PLAINTEXT_2_LEN_TV: usize = CIPHERTEXT_2_LEN_TV;
    const KEYSTREAM_2_TV: [u8; PLAINTEXT_2_LEN_TV] = hex!("bf50e9e7bad0bb68173399");
    const PRK_3E2M_TV: BytesP256ElemLen =
        hex!("0ca3d3398296b3c03900987620c11f6fce70781c1d1219720f9ec08c122d8434");
    const CONTEXT_INFO_MAC_2_TV: [u8; 134] = hex!("27a10441325820356efd53771425e008f3fe3a86c83ff4c6b16e57028ff39d5236c182b202084ba2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072");
    const MAC_2_TV: BytesMac2 = hex!("0943305c899f5c54");
    const ID_CRED_I_TV: [u8; 4] = hex!("a104412b");
    const MAC_3_TV: BytesMac3 = hex!("623c91df41e34c2f");
    const MESSAGE_3_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("52e562097bc417dd5919485ac7891ffd90a9fc"));
    const PRK_4E3M_TV: BytesP256ElemLen =
        hex!("81cc8a298e357044e3c466bb5c0a1e507e01d49238aeba138df94635407c0ff7");
    const MESSAGE_4_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("4828c966b7ca304f83"));
    const PLAINTEXT_4_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(""));
    const K_4_TV: BytesCcmKeyLen = hex!("d3c77872b6eeb508911bdbd308b2e6a0");
    const IV_4_TV: BytesCcmIvLen = hex!("04ff0f44456e96e217853c3601");
    const CRED_I_TV : [u8; 107] = hex!("a2027734322d35302d33312d46462d45462d33372d33322d333908a101a5010202412b2001215820ac75e9ece3e50bfc8ed60399889522405c47bf16df96660a41298cb4307f7eb62258206e5de611388a4b8a8211334ac7d37ecb52a387d257e6db3c2a93df21ff3affc8");
    const ID_CRED_R_TV: [u8; 4] = hex!("a1044132");
    const CRED_R_TV : [u8; 95] = hex!("a2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072");
    const PLAINTEXT_2_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("2732480943305c899f5c54"));
    const SK_I_TV: BytesP256ElemLen =
        hex!("fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b");
    const X_TV: BytesP256ElemLen =
        hex!("368ec1f69aeb659ba37d5a8d45b21bdc0299dceaa8ef235f3ca42ce3530f9525");
    const G_R_TV: BytesP256ElemLen =
        hex!("bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f0");
    const PLAINTEXT_3_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("2b48623c91df41e34c2f"));
    const SALT_3E2M_TV: BytesHashLen =
        hex!("af4e103a47cb3cf32570d5c25ad27732bd8d8178e9a69d061c31a27f8e3ca926");
    const SALT_4E3M_TV: BytesHashLen =
        hex!("cfddf9515a7e46e7b4dbff31cbd56cd04ba332250de9ea5de1caf9f6d13914a7");
    const G_XY_TV: BytesP256ElemLen =
        hex!("2f0cb7e860ba538fbf5c8bded009f6259b4b628fe1eb7dbe9378e5ecf7a824ba");
    const PRK_OUT_TV: BytesHashLen =
        hex!("2c71afc1a9338a940bb3529ca734b886f30d1aba0b4dc51beeaeabdfea9ecbf8");
    const PRK_EXPORTER_TV: BytesHashLen =
        hex!("e14d06699cee248c5a04bf9227bbcd4ce394de7dcb56db43555474171e6446db");
    const OSCORE_MASTER_SECRET_TV: BytesCcmKeyLen = hex!("f9868f6a3aca78a05d1485b35030b162");
    const OSCORE_MASTER_SALT_TV: [u8; 8] = hex!("ada24c7dbfc85eeb");

    // invalid test vectors, should result in a parsing error
    const MESSAGE_1_INVALID_ARRAY_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "8403025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"
    ));
    // This is invalid because the h'0e' byte string is a text string instead
    const MESSAGE_1_INVALID_C_I_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "03025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa9610e"
    ));
    const MESSAGE_1_INVALID_CIPHERSUITE_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!(
        "0381025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"
    ));
    const MESSAGE_1_INVALID_TEXT_EPHEMERAL_KEY_TV: LakeMessageBuffer = LakeBuffer::new_from_array(
        &hex!("0302782020616972207370656564206F66206120756E6C6164656E207377616C6C6F77200e"),
    );
    const MESSAGE_2_INVALID_NUMBER_OF_CBOR_SEQUENCE_TV: LakeMessageBuffer = LakeBuffer::new_from_array(&hex!("5820419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d54B9862a11de42a95d785386a"));
    const PLAINTEXT_2_SURPLUS_MAP_ID_CRED_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("27a10442321048fa5efa2ebf920bf3"));
    const PLAINTEXT_2_SURPLUS_BSTR_ID_CRED_TV: LakeMessageBuffer =
        LakeBuffer::new_from_array(&hex!("27413248fa5efa2ebf920bf3"));

    #[test]
    fn test_ecdh() {
        let g_xy = p256_ecdh(&mut default_crypto(), &X_TV, &G_Y_TV);

        assert_eq!(g_xy, G_XY_TV);
    }
    #[test]
    fn test_ecdh_psk() {
        let g_xy = p256_ecdh(&mut default_crypto(), &X_PSK_TV, &G_Y_PSK_TV);
        let g_yx = p256_ecdh(&mut default_crypto(), &Y_PSK_TV, &G_X_PSK_TV);

        assert_eq!(g_xy, G_XY_PSK_TV);
        assert_eq!(g_yx, G_XY_PSK_TV);
    }

    #[test]
    fn test_encode_message_1() {
        let message_1 =
            encode_message_1(METHOD_TV, &SUITES_I_TV, &G_X_TV, C_I_TV, &EadItems::new()).unwrap();

        assert_eq!(message_1.len(), 39);
        assert_eq!(message_1, MESSAGE_1_TV);
    }

    #[test]
    fn test_encode_message_1_psk() {
        let message_1 = encode_message_1(
            METHOD_PSK_TV,
            &SUITES_I_PSK_TV,
            &G_X_PSK_TV,
            C_I_PSK_TV,
            &EadItems::new(),
        )
        .unwrap();

        assert_eq!(message_1.len(), 37);
        assert_eq!(message_1, MESSAGE_1_PSK_TV);
    }

    #[test]
    fn test_parse_suites_i() {
        // skip the fist byte (method)
        let decoder = CBORDecoder::new(&MESSAGE_1_TV.as_slice()[1..]);
        let res = parse_suites_i(decoder);
        assert!(res.is_ok());
        let (suites_i, _decoder) = res.unwrap();
        assert_eq!(suites_i, SUITES_I_TV);

        // skip the fist byte (method)
        let decoder = CBORDecoder::new(&MESSAGE_1_TV_SUITE_ONLY_A.as_slice()[1..]);
        let res = parse_suites_i(decoder);
        assert!(res.is_ok());
        let (suites_i, _decoder) = res.unwrap();
        assert_eq!(suites_i[0], 0x18);

        // skip the fist byte (method)
        let decoder = CBORDecoder::new(&MESSAGE_1_TV_SUITE_ONLY_B.as_slice()[1..]);
        let res = parse_suites_i(decoder);
        assert!(res.is_ok());
        let (suites_i, _decoder) = res.unwrap();
        assert_eq!(suites_i.len(), 2);
        assert_eq!(suites_i[0], 0x02);
        assert_eq!(suites_i[1], 0x01);

        // skip the fist byte (method)
        let decoder = CBORDecoder::new(&MESSAGE_1_TV_SUITE_ONLY_C.as_slice()[1..]);
        let res = parse_suites_i(decoder);
        assert!(res.is_ok());
        let (suites_i, _decoder) = res.unwrap();
        assert_eq!(suites_i.len(), 2);
        assert_eq!(suites_i[0], 0x02);
        assert_eq!(suites_i[1], 0x19);

        // skip the fist byte (method)
        let decoder = CBORDecoder::new(&MESSAGE_1_TV_SUITE_ONLY_ERR.as_slice()[1..]);
        let res = parse_suites_i(decoder);
        assert_eq!(res.unwrap_err(), LAKEError::ParsingError);
    }

    #[test]
    fn test_parse_message_1() {
        // first time message_1 parsing
        let res = parse_message_1(&MESSAGE_1_TV_FIRST_TIME);
        assert!(res.is_ok());
        let (method, suites_i, g_x, c_i, ead_1) = res.unwrap();

        assert_eq!(method, METHOD_TV_FIRST_TIME.into());
        assert_eq!(suites_i, SUITES_I_TV_FIRST_TIME);
        assert_eq!(g_x, G_X_TV_FIRST_TIME);
        assert_eq!(c_i, C_I_TV_FIRST_TIME);
        assert!(ead_1.is_empty());

        // second time message_1
        let res = parse_message_1(&MESSAGE_1_TV);
        assert!(res.is_ok());
        let (method, suites_i, g_x, c_i, ead_1) = res.unwrap();

        assert_eq!(method, METHOD_TV.into());
        assert_eq!(suites_i, SUITES_I_TV);
        assert_eq!(g_x, G_X_TV);
        assert_eq!(c_i, C_I_TV);
        assert!(ead_1.is_empty());
    }

    #[test]
    fn test_parse_message_1_psk() {
        // first time message_1 parsing
        let res = parse_message_1(&MESSAGE_1_PSK_TV);
        assert!(res.is_ok());
        let (method, suites_i, g_x, c_i, ead_1) = res.unwrap();

        assert_eq!(method, METHOD_PSK_TV.into());
        assert_eq!(suites_i, SUITES_I_PSK_TV);
        assert_eq!(g_x, G_X_PSK_TV);
        assert_eq!(c_i, C_I_PSK_TV);
        assert!(ead_1.is_empty());
    }

    #[test]
    fn test_parse_message_1_invalid_traces() {
        assert_eq!(
            parse_message_1(&MESSAGE_1_INVALID_ARRAY_TV).unwrap_err(),
            LAKEError::ParsingError
        );

        assert_eq!(
            parse_message_1(&MESSAGE_1_INVALID_C_I_TV).unwrap_err(),
            LAKEError::ParsingError
        );

        assert_eq!(
            parse_message_1(&MESSAGE_1_INVALID_CIPHERSUITE_TV).unwrap_err(),
            LAKEError::ParsingError
        );

        assert_eq!(
            parse_message_1(&MESSAGE_1_INVALID_TEXT_EPHEMERAL_KEY_TV).unwrap_err(),
            LAKEError::ParsingError
        );
    }

    #[test]
    fn test_parse_message_2_invalid_traces() {
        assert_eq!(
            parse_message_2(&MESSAGE_2_INVALID_NUMBER_OF_CBOR_SEQUENCE_TV).unwrap_err(),
            LAKEError::ParsingError
        );
    }

    #[test]
    fn test_encode_message_2() {
        let message_2 = encode_message_2(&G_Y_TV, &CIPHERTEXT_2_TV);

        assert_eq!(message_2, MESSAGE_2_TV);
    }

    #[test]
    fn test_encode_message_2_psk() {
        let message_2 = encode_message_2(&G_Y_PSK_TV, &CIPHERTEXT_2_PSK_TV);

        assert_eq!(message_2, MESSAGE_2_PSK_TV);
    }

    #[test]
    fn test_parse_message_2() {
        let ret = parse_message_2(&MESSAGE_2_TV);
        assert!(ret.is_ok());
        let (g_y, ciphertext_2) = ret.unwrap();

        assert_eq!(g_y, G_Y_TV);
        assert_eq!(ciphertext_2, CIPHERTEXT_2_TV);
    }

    #[test]
    fn test_parse_message_2_psk() {
        let ret = parse_message_2(&MESSAGE_2_PSK_TV);
        assert!(ret.is_ok());
        let (g_y, ciphertext_2) = ret.unwrap();

        assert_eq!(g_y, G_Y_PSK_TV);
        assert_eq!(ciphertext_2, CIPHERTEXT_2_PSK_TV);
    }

    #[test]
    fn test_compute_th_2() {
        let th_2 = compute_th_2(&mut default_crypto(), &G_Y_TV, &H_MESSAGE_1_TV);
        assert_eq!(th_2, TH_2_TV);
    }

    #[test]
    fn test_compute_th_2_psk() {
        let th_2 = compute_th_2(&mut default_crypto(), &G_Y_PSK_TV, &H_MESSAGE_1_PSK_TV);
        assert_eq!(th_2, TH_2_PSK_TV);
    }

    #[test]
    fn test_compute_th_3() {
        let th_3 = compute_th_3(
            &mut default_crypto(),
            &TH_2_TV,
            &PLAINTEXT_2_TV,
            Some(&CRED_R_TV),
        );
        assert_eq!(th_3, TH_3_TV);
    }

    #[test]
    fn test_compute_th_3_psk() {
        let th_3 = compute_th_3(
            &mut default_crypto(),
            &TH_2_PSK_TV,
            &PLAINTEXT_2_PSK_TV,
            None,
        );
        assert_eq!(th_3, TH_3_PSK_TV);
    }

    #[test]
    fn test_compute_th_4() {
        let th_4 = compute_th_4(
            &mut default_crypto(),
            &TH_3_TV,
            &CRED_I_TV,
            Th4Input::Stat {
                plaintext_3: &PLAINTEXT_3_TV,
            },
        )
        .unwrap();
        assert_eq!(th_4, TH_4_TV);
    }

    #[test]
    fn test_compute_th_4_psk() {
        let th_4 = compute_th_4(
            &mut default_crypto(),
            &TH_3_PSK_TV,
            &CRED_I_PSK_TV,
            Th4Input::Psk {
                id_cred: &ID_CRED_PSK_TV,
                cred_r: &CRED_R_PSK_TV,
                ead_3: &EadItems::new(),
            },
        )
        .unwrap();
        assert_eq!(th_4, TH_4_PSK_TV);
    }

    #[test]
    fn test_compute_th_4_psk_ead_3_longer_than_max_ead_len() {
        // Each item fits an EADBuffer; together they exceed MAX_EAD_LEN.
        let item =
            EADItem::new_full(EAD_DUMMY_LABEL_TV, false, Some(&[0xa5; MAX_EAD_LEN / 2])).unwrap();
        let mut ead_3 = EadItems::new();
        ead_3.try_push(item.clone()).unwrap();
        ead_3.try_push(item.clone()).unwrap();
        let encoded = item.encode().unwrap();
        assert!(2 * encoded.len() > MAX_EAD_LEN);

        let mut input = LakeBuffer::<{ 4 * MAX_EAD_LEN }>::new();
        input
            .extend_from_slice(&[CBOR_BYTE_STRING, SHA256_DIGEST_LEN as u8])
            .unwrap();
        input.extend_from_slice(&TH_3_PSK_TV).unwrap();
        input.extend_from_slice(&ID_CRED_PSK_TV).unwrap();
        input.extend_from_slice(encoded.as_slice()).unwrap();
        input.extend_from_slice(encoded.as_slice()).unwrap();
        input.extend_from_slice(&CRED_I_PSK_TV).unwrap();
        input.extend_from_slice(&CRED_R_PSK_TV).unwrap();

        let th_4 = compute_th_4(
            &mut default_crypto(),
            &TH_3_PSK_TV,
            &CRED_I_PSK_TV,
            Th4Input::Psk {
                id_cred: &ID_CRED_PSK_TV,
                cred_r: &CRED_R_PSK_TV,
                ead_3: &ead_3,
            },
        );
        assert_eq!(
            th_4,
            Ok(sha256_digest(&mut default_crypto(), input.as_slice()))
        );
    }

    #[test]
    fn test_compute_th_4_psk_rejects_unencodable_ead_item() {
        // The value fills the EADBuffer, so the label no longer fits.
        const HEAD: usize = if MAX_EAD_LEN - 2 <= u8::MAX as usize {
            2
        } else {
            3
        };
        let item =
            EADItem::new_full(EAD_DUMMY_LABEL_TV, false, Some(&[0; MAX_EAD_LEN - HEAD])).unwrap();
        let mut ead_3 = EadItems::new();
        ead_3.try_push(item).unwrap();

        let th_4 = compute_th_4(
            &mut default_crypto(),
            &TH_3_PSK_TV,
            &CRED_I_PSK_TV,
            Th4Input::Psk {
                id_cred: &ID_CRED_PSK_TV,
                cred_r: &CRED_R_PSK_TV,
                ead_3: &ead_3,
            },
        );
        assert_eq!(th_4, Err(LAKEError::EadTooLongError));
    }

    #[test]
    fn test_lake_kdf() {
        const LEN_TV: usize = PLAINTEXT_2_LEN_TV;

        let output: [u8; LEN_TV] = lake_kdf_owned(&mut default_crypto(), &PRK_2E_TV, 0u8, &TH_2_TV);
        for i in 0..KEYSTREAM_2_TV.len() {
            assert_eq!(KEYSTREAM_2_TV[i], output[i]);
        }

        let output_2: [u8; MAC_LENGTH_2] = lake_kdf_owned(
            &mut default_crypto(),
            &PRK_3E2M_TV,
            2u8,
            &CONTEXT_INFO_MAC_2_TV,
        );

        for i in 0..MAC_2_TV.len() {
            assert_eq!(MAC_2_TV[i], output_2[i]);
        }
    }

    #[test]
    fn test_encrypt_message_3() {
        let message_3 = encrypt_message_3(
            &mut default_crypto(),
            &PRK_3E2M_TV,
            &TH_3_TV,
            &PLAINTEXT_3_TV,
            None,
        );
        assert_eq!(message_3, Ok(MESSAGE_3_TV));
    }

    #[test]
    fn test_encrypt_message_3b_psk() {
        let ciphertext_3b = encrypt_message_3(
            &mut default_crypto(),
            &PRK_4E3M_PSK_TV,
            &TH_3_PSK_TV,
            &PLAINTEXT_3B_PSK_TV,
            Some((&ID_CRED_PSK_TV, &CRED_I_PSK_TV, &CRED_R_PSK_TV)),
        );
        assert_eq!(ciphertext_3b, Ok(CIPHERTEXT_3B_PSK_TV));
    }

    #[test]
    fn test_encrypt_plaintext_3a_psk() {
        let ciphertext_3a = encrypt_decrypt_ciphertext_3a(
            &mut default_crypto(),
            &PRK_3E2M_PSK_TV,
            &TH_3_PSK_TV,
            &PLAINTEXT_3A_PSK_TV,
        );
        assert_eq!(ciphertext_3a, CIPHERTEXT_3A_PSK_TV);
    } //encrypt_decrypt_ciphertext_3a

    #[test]
    fn test_decrypt_ciphertext_3a_psk() {
        let plaintext_3a = encrypt_decrypt_ciphertext_3a(
            &mut default_crypto(),
            &PRK_3E2M_PSK_TV,
            &TH_3_PSK_TV,
            &CIPHERTEXT_3A_PSK_TV,
        );
        assert_eq!(plaintext_3a, PLAINTEXT_3A_PSK_TV);
    } //encrypt_decrypt_ciphertext_3a

    #[test]
    fn test_decrypt_message_3() {
        let plaintext_3 = decrypt_message_3(
            &mut default_crypto(),
            &PRK_3E2M_TV,
            &TH_3_TV,
            &MESSAGE_3_TV,
            None,
        );
        assert!(plaintext_3.is_ok());
        assert_eq!(plaintext_3.unwrap(), PLAINTEXT_3_TV);
    }

    #[test]
    fn test_decrypt_message_3b_psk() {
        let plaintext_3b = decrypt_message_3(
            &mut default_crypto(),
            &PRK_4E3M_PSK_TV,
            &TH_3_PSK_TV,
            &CIPHERTEXT_3B_PSK_TV,
            Some((&ID_CRED_PSK_TV, &CRED_I_PSK_TV, &CRED_R_PSK_TV)),
        );
        assert_eq!(plaintext_3b.unwrap(), PLAINTEXT_3B_PSK_TV);
    }

    #[test]
    fn test_decrypt_message_3_malformed_returns_error() {
        for malformed in malformed_bstr_messages() {
            assert_eq!(
                decrypt_message_3(
                    &mut default_crypto(),
                    &PRK_3E2M_TV,
                    &TH_3_TV,
                    &malformed,
                    None,
                ),
                Err(LAKEError::ParsingError)
            );
        }
    }

    #[test]
    fn test_decrypt_message_4_malformed_returns_error() {
        for malformed in malformed_bstr_messages() {
            assert_eq!(
                decrypt_message_4(&mut default_crypto(), &PRK_4E3M_TV, &TH_4_TV, &malformed),
                Err(LAKEError::ParsingError)
            );
        }
    }

    /// Inputs that are not exactly one definite-length byte string, or whose payload is shorter than
    /// the AEAD tag. All must be rejected with `ParsingError` rather than panicking.
    fn malformed_bstr_messages() -> [LakeMessageBuffer; 9] {
        [
            LakeMessageBuffer::new(),                                  // empty
            LakeMessageBuffer::new_from_slice(&[0x41]).unwrap(), // declares 1 byte, none present
            LakeMessageBuffer::new_from_slice(&[0x58]).unwrap(), // truncated extended-length header
            LakeMessageBuffer::new_from_slice(&[0x58, 0x20]).unwrap(), // declares 32 bytes, none present
            LakeMessageBuffer::new_from_slice(&[0x59, 0x00]).unwrap(), // 16-bit length form, unsupported by the decoder
            LakeMessageBuffer::new_from_slice(&[0x00]).unwrap(),       // not a byte string
            LakeMessageBuffer::new_from_slice(&[0x40]).unwrap(), // empty bstr, shorter than tag
            LakeMessageBuffer::new_from_slice(&[0x41, 0x00]).unwrap(), // 1-byte bstr, shorter than tag
            // An otherwise valid tag-length bstr with a trailing byte: only the trailing-byte check
            // rejects it, so this catches a regression in that behaviour.
            LakeMessageBuffer::new_from_slice(&[0x48, 0, 0, 0, 0, 0, 0, 0, 0, 0x00]).unwrap(),
        ]
    }

    #[test]
    fn test_decrypt_tag_length_payload_returns_mac_error() {
        // A payload of exactly one AEAD tag is well-formed and reaches the AEAD, which then fails
        // tag verification rather than being rejected as a parsing error.
        let tag_only = LakeMessageBuffer::new_from_slice(&[0x48, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            decrypt_message_3(
                &mut default_crypto(),
                &PRK_3E2M_TV,
                &TH_3_TV,
                &tag_only,
                None
            ),
            Err(LAKEError::MacVerificationFailed)
        );
        assert_eq!(
            decrypt_message_4(&mut default_crypto(), &PRK_4E3M_TV, &TH_4_TV, &tag_only),
            Err(LAKEError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_compute_mac_3() {
        let mac_3 = compute_mac_3(
            &mut default_crypto(),
            &PRK_4E3M_TV,
            &TH_3_TV,
            &ID_CRED_I_TV,
            &CRED_I_TV,
            &EadItems::new(),
        )
        .unwrap();
        assert_eq!(mac_3, MAC_3_TV);
    }

    #[test]
    fn test_compute_and_verify_mac_2() {
        let rcvd_mac_2 = compute_mac_2(
            &mut default_crypto(),
            &PRK_3E2M_TV,
            C_R_TV,
            &ID_CRED_R_TV,
            &CRED_R_TV,
            &TH_2_TV,
            &EadItems::new(),
        )
        .unwrap();

        assert_eq!(rcvd_mac_2, MAC_2_TV);
    }

    #[test]
    fn test_kdf_context_too_long() {
        let cred = [0xaa; MAX_KDF_CONTEXT_LEN];
        assert_eq!(
            encode_kdf_context(None, &ID_CRED_I_TV, &TH_3_TV, &cred, &EadItems::new()).unwrap_err(),
            LAKEError::EncodingError
        );
        assert_eq!(
            compute_mac_2::<MAC_LENGTH_2>(
                &mut default_crypto(),
                &PRK_3E2M_TV,
                C_R_TV,
                &ID_CRED_R_TV,
                &cred,
                &TH_2_TV,
                &EadItems::new(),
            )
            .unwrap_err(),
            LAKEError::EncodingError
        );
        assert_eq!(
            compute_mac_3::<MAC_LENGTH_3>(
                &mut default_crypto(),
                &PRK_4E3M_TV,
                &TH_3_TV,
                &ID_CRED_I_TV,
                &cred,
                &EadItems::new(),
            )
            .unwrap_err(),
            LAKEError::EncodingError
        );
    }

    #[test]
    fn test_encode_plaintext_2() {
        let plaintext_2 = encode_plaintext_2(
            C_R_TV,
            Some((
                IdCred::from_full_value(&ID_CRED_R_TV[..])
                    .unwrap()
                    .as_encoded_value(),
                &MAC_2_TV.into(),
            )),
            &EadItems::new(),
        )
        .unwrap();

        assert_eq!(plaintext_2, PLAINTEXT_2_TV);
    }

    #[test]
    fn test_encode_plaintext_2_too_long() {
        let id_cred_r = vec![0xaa; MAX_MESSAGE_SIZE_LEN - C_R_TV.as_cbor().len() - 2 - 4];
        assert_eq!(
            encode_plaintext_2(
                C_R_TV,
                Some((&id_cred_r, &MAC_2_TV.into())),
                &EadItems::new()
            )
            .unwrap_err(),
            LAKEError::EncodingError
        );
    }

    #[test]
    fn test_encode_plaintext_2_psk() {
        let plaintext_2 = encode_plaintext_2(C_R_PSK_TV, None, &EadItems::new()).unwrap();

        assert_eq!(plaintext_2, PLAINTEXT_2_PSK_TV);
    }

    #[test]
    fn test_parse_plaintext_2_invalid_traces() {
        let ret = decode_plaintext_2(&PLAINTEXT_2_SURPLUS_MAP_ID_CRED_TV);
        assert_eq!(ret.unwrap_err(), LAKEError::ParsingError);

        let ret = decode_plaintext_2(&PLAINTEXT_2_SURPLUS_BSTR_ID_CRED_TV);
        assert_eq!(ret.unwrap_err(), LAKEError::ParsingError);
    }

    #[test]
    fn test_decode_plaintext_2() {
        let plaintext_2 = decode_plaintext_2(&PLAINTEXT_2_TV);
        assert!(plaintext_2.is_ok());
        let (c_r, id_cred_r, mac_2, ead_2) = plaintext_2.unwrap();
        assert_eq!(c_r, C_R_TV);
        assert_eq!(id_cred_r.as_full_value(), ID_CRED_R_TV);
        assert_eq!(mac_2, MAC_2_TV);
        assert!(ead_2.is_empty());
    }

    #[test]
    fn test_encrypt_decrypt_ciphertext_2() {
        // test decryption
        let plaintext_2 = encrypt_decrypt_ciphertext_2(
            &mut default_crypto(),
            &PRK_2E_TV,
            &TH_2_TV,
            &CIPHERTEXT_2_TV,
        );

        assert_eq!(plaintext_2, PLAINTEXT_2_TV);

        // test encryption
        let ciphertext_2 =
            encrypt_decrypt_ciphertext_2(&mut default_crypto(), &PRK_2E_TV, &TH_2_TV, &plaintext_2);

        assert_eq!(ciphertext_2, CIPHERTEXT_2_TV);
    }

    #[test]
    fn test_encrypt_decrypt_ciphertext_2_psk() {
        // test decryption
        let plaintext_2 = encrypt_decrypt_ciphertext_2(
            &mut default_crypto(),
            &PRK_2E_PSK_TV,
            &TH_2_PSK_TV,
            &CIPHERTEXT_2_PSK_TV,
        );

        assert_eq!(plaintext_2, PLAINTEXT_2_PSK_TV);

        // test encryption
        let ciphertext_2 = encrypt_decrypt_ciphertext_2(
            &mut default_crypto(),
            &PRK_2E_PSK_TV,
            &TH_2_PSK_TV,
            &plaintext_2,
        );

        assert_eq!(ciphertext_2, CIPHERTEXT_2_PSK_TV);
    }

    #[test]
    fn test_decode_plaintext_4() {
        let plaintext_4 = decode_plaintext_4(&PLAINTEXT_4_TV);
        assert!(plaintext_4.is_ok());
        let ead_4 = plaintext_4.unwrap();
        assert!(ead_4.is_empty());
    }

    #[test]
    fn test_encrypt_message_4() {
        let message_4 = encrypt_message_4(
            &mut default_crypto(),
            &PRK_4E3M_TV,
            &TH_4_TV,
            &PLAINTEXT_4_TV,
        );
        assert_eq!(message_4, Ok(MESSAGE_4_TV));
    }

    #[test]
    fn test_encrypt_message_4_psk() {
        let message_4 = encrypt_message_4(
            &mut default_crypto(),
            &PRK_4E3M_PSK_TV,
            &TH_4_PSK_TV,
            &PLAINTEXT_4_PSK_TV,
        );
        assert_eq!(message_4, Ok(MESSAGE_4_PSK_TV));
    }

    #[test]
    fn test_decrypt_message_4() {
        let plaintext_4 =
            decrypt_message_4(&mut default_crypto(), &PRK_4E3M_TV, &TH_4_TV, &MESSAGE_4_TV);
        assert!(plaintext_4.is_ok());
        assert_eq!(plaintext_4.unwrap(), PLAINTEXT_4_TV);
    }

    #[test]
    fn test_decrypt_message_4_psk() {
        let plaintext_4 = decrypt_message_4(
            &mut default_crypto(),
            &PRK_4E3M_PSK_TV,
            &TH_4_PSK_TV,
            &MESSAGE_4_PSK_TV,
        );
        assert!(plaintext_4.is_ok());
        assert_eq!(plaintext_4.unwrap(), PLAINTEXT_4_PSK_TV);
    }

    #[test]
    fn test_encode_parse_ciphertext_3a_extended_bstr_len() {
        let ciphertext = LakeMessageBuffer::new_from_slice(&[0xAA; 24]).unwrap();

        let encoded = encode_ciphertext_3a(ciphertext).unwrap();

        assert_eq!(encoded[0], 0x58);
        assert_eq!(encoded[1], 24);
        assert_eq!(parse_message_3(&encoded).unwrap().as_slice(), &[0xAA; 24]);
    }

    #[test]
    fn test_compute_k_4_iv_4() {
        let (k_4, iv_4) = compute_k_4_iv_4(&mut default_crypto(), &PRK_4E3M_TV, &TH_4_TV);
        assert_eq!(k_4, K_4_TV);
        assert_eq!(iv_4, IV_4_TV);
    }

    #[test]
    fn test_compute_k_4_iv_4_psk() {
        let (k_4, iv_4) = compute_k_4_iv_4(&mut default_crypto(), &PRK_4E3M_PSK_TV, &TH_4_PSK_TV);
        assert_eq!(k_4, K_4_PSK_TV);
        assert_eq!(iv_4, IV_4_PSK_TV);
    }

    #[test]
    fn test_compute_prk_4e3m() {
        let prk_4e3m = compute_prk_4e3m(&mut default_crypto(), &SALT_4E3M_TV, &SK_I_TV, &G_Y_TV);
        assert_eq!(prk_4e3m, PRK_4E3M_TV);
    }

    #[test]
    fn test_compute_prk_4e3m_psk() {
        let psk = BufferPsk::new_from_slice(&PSK_TV)
            .map_err(|_| LAKEError::ParsingError)
            .unwrap();
        let prk_4e3m = compute_prk_4e3m_psk(&mut default_crypto(), &SALT_4E3M_PSK_TV, &psk);
        assert_eq!(prk_4e3m, PRK_4E3M_PSK_TV);
    }

    // fn test_compute_prk_4e3m_rpsk() {
    //     let prk_4e3m = compute_prk_4e3m_psk(&mut default_crypto(), &SALT_4E3M_PSK_TV, &R_PSK_TV);
    //     assert_eq!(prk_4e3m, PRK_4E3M_R_PSK_TV);
    // }
    #[test]
    fn test_symmetric_32_bytes() {
        let psk_32 = BufferPsk::new_from_slice(&[0xAB; 32]).unwrap();
        let psk_16 = BufferPsk::new_from_slice(&[0xAB; 16]).unwrap();
        let prk_32 = compute_prk_4e3m_psk(&mut default_crypto(), &SALT_4E3M_PSK_TV, &psk_32);
        let prk_16 = compute_prk_4e3m_psk(&mut default_crypto(), &SALT_4E3M_PSK_TV, &psk_16);

        assert_ne!(prk_32, prk_16);
    }

    #[test]
    fn test_compute_prk_3e2m() {
        let prk_3e2m = compute_prk_3e2m(&mut default_crypto(), &SALT_3E2M_TV, &X_TV, &G_R_TV);
        assert_eq!(prk_3e2m, PRK_3E2M_TV);
    }

    #[test]
    fn test_compute_prk_2e() {
        let prk_2e = compute_prk_2e(&mut default_crypto(), &X_TV, &G_Y_TV, &TH_2_TV);
        assert_eq!(prk_2e, PRK_2E_TV);
    }

    #[test]
    fn test_encode_plaintext_3() {
        let plaintext_3 = encode_plaintext_3(
            Some((
                IdCred::from_full_value(&ID_CRED_I_TV[..])
                    .unwrap()
                    .as_encoded_value(),
                &MAC_3_TV.into(),
            )),
            &EadItems::new(),
        )
        .unwrap();
        assert_eq!(plaintext_3, PLAINTEXT_3_TV);
    }

    #[test]
    fn test_decode_plaintext_3() {
        let (id_cred_i, mac_3, ead_3) = decode_plaintext_3(&PLAINTEXT_3_TV).unwrap();

        assert_eq!(mac_3, MAC_3_TV);
        assert_eq!(id_cred_i.as_full_value(), ID_CRED_I_TV);
        assert!(ead_3.is_empty());
    }

    #[test]
    fn test_encode_ead_item() {
        let ead_item =
            EADItem::new_full(EAD_DUMMY_LABEL_TV, true, Some(EAD_DUMMY_VALUE_TV)).unwrap();

        let res = ead_item.encode();
        assert!(res.is_ok());
        let ead_buffer = res.unwrap();
        assert_eq!(ead_buffer, EAD_DUMMY_CRITICAL_TV);
    }

    #[test]
    fn test_encode_message_with_ead_item() {
        let method_tv = METHOD_TV;
        let c_i_tv = C_I_TV;
        let ead_item =
            EADItem::new_full(EAD_DUMMY_LABEL_TV, true, Some(EAD_DUMMY_VALUE_TV)).unwrap();

        let mut ead = EadItems::new();
        ead.try_push(ead_item).unwrap();

        let res = encode_message_1(method_tv, &SUITES_I_TV, &G_X_TV, c_i_tv, &ead);
        assert!(res.is_ok());
        let message_1 = res.unwrap();

        assert_eq!(message_1, MESSAGE_1_WITH_DUMMY_CRITICAL_EAD_TV);
    }

    #[test]
    fn test_encode_message_with_large_ead_item() {
        // FIXME: This only works with the default parameters, where 4 EAD items can be had that
        // together exceed the maximum size.

        let method_tv = METHOD_TV;
        let c_i_tv = C_I_TV;

        let ead_item = EADItem::new_full(
            EAD_DUMMY_LABEL_TV,
            true,
            // Enough for the pre-buffer encoding, but still large
            Some(&[0; MAX_EAD_LEN - 3]),
        )
        .unwrap();

        let mut ead = EadItems::new();
        ead.try_push(ead_item.clone()).unwrap();
        ead.try_push(ead_item.clone()).unwrap();
        ead.try_push(ead_item.clone()).unwrap();
        ead.try_push(ead_item).unwrap();

        let res = encode_message_1(method_tv, &SUITES_I_TV, &G_X_TV, c_i_tv, &ead);
        assert_eq!(res.unwrap_err(), LAKEError::EadTooLongError);
    }

    #[test]
    fn test_parse_ead_item() {
        let message_tv_offset = MESSAGE_1_TV.len();

        let ead = parse_eads(&MESSAGE_1_WITH_DUMMY_EAD_TV.as_slice()[message_tv_offset..]).unwrap();

        let mut ead = ead.iter();
        let ead_item = ead.next().unwrap();
        assert!(!ead_item.is_critical());
        assert_eq!(ead_item.label(), EAD_DUMMY_LABEL_TV);
        assert_eq!(ead_item.value_bytes(), Some(EAD_DUMMY_VALUE_TV));
        // only 1 ead
        assert!(ead.next().is_none());

        let ead = parse_eads(&MESSAGE_1_WITH_DUMMY_CRITICAL_EAD_TV.as_slice()[message_tv_offset..])
            .unwrap();

        let mut ead = ead.iter();
        let ead_item = ead.next().unwrap();
        assert!(ead_item.is_critical());
        assert_eq!(ead_item.label(), EAD_DUMMY_LABEL_TV);
        assert_eq!(ead_item.value_bytes(), Some(EAD_DUMMY_VALUE_TV));
        // only 1 ead
        assert!(ead.next().is_none());

        let ead = parse_eads(&MESSAGE_1_WITH_DUMMY_EAD_NO_VALUE_TV.as_slice()[message_tv_offset..])
            .unwrap();
        let ead = &ead.iter().next().unwrap();
        assert!(!ead.is_critical());
        assert_eq!(ead.label(), EAD_DUMMY_LABEL_TV);
        assert!(ead.value_bytes().is_none());

        let ead = parse_eads(&MESSAGE_1_WITH_TWO_EADS.as_slice()[message_tv_offset..]).unwrap();

        let mut ead = ead.iter();
        let fst_ead = ead.next().unwrap();
        assert!(!fst_ead.is_critical());
        assert_eq!(fst_ead.label(), EAD_DUMMY_LABEL_TV);
        assert_eq!(fst_ead.value_bytes(), Some(EAD_DUMMY_VALUE_TV));
        let snd_ead = ead.next().unwrap();
        assert!(snd_ead.is_critical());
        assert_eq!(snd_ead.label(), EAD_DUMMY_LABEL_TV);
        assert_eq!(snd_ead.value_bytes(), Some(EAD_DUMMY_VALUE_TV));
        assert!(ead.next().is_none());
    }

    #[test]
    fn test_parse_message_with_ead_item() {
        let res = parse_message_1(&MESSAGE_1_WITH_DUMMY_CRITICAL_EAD_TV);
        assert!(res.is_ok());
        let (_method, _suites_i, _g_x, _c_i, ead_1) = res.unwrap();

        let ead_1 = &ead_1.iter().next().unwrap();
        assert!(ead_1.is_critical());
        assert_eq!(ead_1.label(), EAD_DUMMY_LABEL_TV);
        assert_eq!(ead_1.value_bytes(), Some(EAD_DUMMY_VALUE_TV));
    }

    #[test]
    fn test_compute_prk_out() {
        let prk_out: BytesHashLen =
            lake_kdf_owned(&mut default_crypto(), &PRK_4E3M_TV, 7u8, &TH_4_TV);

        assert_eq!(prk_out, PRK_OUT_TV);
    }

    #[test]
    fn test_compute_prk_out_psk() {
        let prk_out: BytesHashLen =
            lake_kdf_owned(&mut default_crypto(), &PRK_4E3M_PSK_TV, 7u8, &TH_4_PSK_TV);

        assert_eq!(prk_out, PRK_OUT_PSK_TV);
    }

    #[test]
    fn test_compute_prk_exporter() {
        let prk_exporter = lake_kdf_owned(&mut default_crypto(), &PRK_OUT_TV, 10u8, &[]);

        assert_eq!(prk_exporter, PRK_EXPORTER_TV);
    }

    #[test]
    fn test_compute_prk_exporter_psk() {
        let prk_exporter = lake_kdf_owned(&mut default_crypto(), &PRK_OUT_PSK_TV, 10u8, &[]);

        assert_eq!(prk_exporter, PRK_EXPORTER_PSK_TV);
    }

    #[test]
    fn test_compute_oscore_master_secret_salt() {
        let mut oscore_master_secret_buf = Vec::new();
        oscore_master_secret_buf.resize(OSCORE_MASTER_SECRET_TV.len(), 0xff);
        lake_kdf(
            &mut default_crypto(),
            &PRK_EXPORTER_TV,
            0u8,
            &[],
            &mut oscore_master_secret_buf,
        );
        assert_eq!(oscore_master_secret_buf, &OSCORE_MASTER_SECRET_TV[..]);

        let mut oscore_master_salt_buf = Vec::new();
        oscore_master_salt_buf.resize(OSCORE_MASTER_SALT_TV.len(), 0x00);
        lake_kdf(
            &mut default_crypto(),
            &PRK_EXPORTER_TV,
            1u8,
            &[],
            &mut oscore_master_salt_buf,
        );

        assert_eq!(oscore_master_salt_buf, &OSCORE_MASTER_SALT_TV[..]);
    }

    #[test]
    fn test_encode_sig_structure_fits_max_context() {
        let cred = [0xaa; MAX_KDF_CONTEXT_LEN - ID_CRED_I_TV.len() - 2 - SHA256_DIGEST_LEN];
        let context =
            encode_kdf_context(None, &ID_CRED_I_TV, &TH_3_TV, &cred, &EadItems::new()).unwrap();
        assert_eq!(context.len(), MAX_KDF_CONTEXT_LEN);

        let mac = [0xbb; MAC_LENGTH_SIG];
        let sig_structure =
            encode_sig_structure(&ID_CRED_I_TV, &TH_3_TV, &cred, &EadItems::new(), &mac).unwrap();
        assert!(sig_structure.as_slice().ends_with(&mac));
    }

    #[test]
    fn test_encode_sig_structure_context_too_long() {
        let cred = [0xaa; MAX_KDF_CONTEXT_LEN];
        let mac = [0xbb; MAC_LENGTH_SIG];
        assert_eq!(
            encode_sig_structure(&ID_CRED_I_TV, &TH_3_TV, &cred, &EadItems::new(), &mac)
                .unwrap_err(),
            LAKEError::EncodingError
        );
    }
}

#[cfg(all(test, feature = "large_buffers"))]
mod rfc9529_method0 {
    use super::*;
    use hexlit::hex;
    use lakers_crypto::default_crypto;
    use lakers_shared::{decode_plaintext_2_sig, decode_plaintext_3_sig, BytesMacSig, LAKESuite};

    const G_XY: BytesP256ElemLen =
        hex!("e5cdf3a986cdac5b7bf04691e2b07c08e71f53998d8f842b7c3fb4d839cf7b28");
    const SIG_2: BufferSignature = BufferSignature::new_from_array(&hex!(
        "c3b5bd44d1e44a085c03d3aede4e1e6c11c572a1968cc3629b505f98c681608d
         3d1de793d1c40eb5dd5d89acf1966aea07022b48cdc99870ebc40374e8fa6e09"
    ));
    const SIG_3: BufferSignature = BufferSignature::new_from_array(&hex!(
        "96e1cd5fceadfac1b5af819443f70924f5719955957fd02655beb4775e1a7318
         6a0d1d3ea683f08f8d03dcecb9cf154e1c6f555a1e12ca118ce42bdba6878907"
    ));

    const TH_2: BytesHashLen =
        hex!("c6405c154c567466ab1df20369500e540e9f14bd3a796a0652cae66c9061688d");
    const PRK_2E: BytesHashLen =
        hex!("d584ac2e5dad5a77d14b53ebe72ef1d5daa8860d399373bf2c240afa7ba804da");
    const PRK_3E2M: BytesHashLen =
        hex!("d584ac2e5dad5a77d14b53ebe72ef1d5daa8860d399373bf2c240afa7ba804da");
    const ID_CRED_R: &[u8] = &hex!("a11822822e4879f2a41b510c1f9b");
    const CRED_R: &[u8] = &hex!(
        "58f13081ee3081a1a003020102020462319ec4300506032b6570301d311b301906035504030c1245
         44484f4320526f6f742045643235353139301e170d3232303331363038323433365a170d32393132
         33313233303030305a30223120301e06035504030c174544484f4320526573706f6e646572204564
         3235353139302a300506032b6570032100a1db47b95184854ad12a0c1a354e418aace33aa0f2c662
         c00b3ac55de92f9359300506032b6570034100b723bc01eab0928e8b2b6c98de19cc3823d46e7d69
         87b032478fecfaf14537a1af14cc8be829c6b73044101837eb4abc949565d86dce51cfae52ab82c1
         52cb02"
    );
    const CONTEXT_2: &[u8] = &hex!(
        "4118a11822822e4879f2a41b510c1f9b5820c6405c154c567466ab1df20369500e540e9f14bd3a79
         6a0652cae66c9061688d58f13081ee3081a1a003020102020462319ec4300506032b6570301d311b
         301906035504030c124544484f4320526f6f742045643235353139301e170d323230333136303832
         3433365a170d3239313233313233303030305a30223120301e06035504030c174544484f43205265
         73706f6e6465722045643235353139302a300506032b6570032100a1db47b95184854ad12a0c1a35
         4e418aace33aa0f2c662c00b3ac55de92f9359300506032b6570034100b723bc01eab0928e8b2b6c
         98de19cc3823d46e7d6987b032478fecfaf14537a1af14cc8be829c6b73044101837eb4abc949565
         d86dce51cfae52ab82c152cb02"
    );
    const MAC_2: BytesMacSig =
        hex!("862a7e5ef147f9a5f4c512e1b6623cd66cd17a7272072bfe5b602ffe307ee0e9");
    const SIG_STRUCTURE_2: &[u8] = &hex!(
        "846a5369676e6174757265314ea11822822e4879f2a41b510c1f9b5901155820c6405c154c567466
         ab1df20369500e540e9f14bd3a796a0652cae66c9061688d58f13081ee3081a1a003020102020462
         319ec4300506032b6570301d311b301906035504030c124544484f4320526f6f7420456432353531
         39301e170d3232303331363038323433365a170d3239313233313233303030305a30223120301e06
         035504030c174544484f4320526573706f6e6465722045643235353139302a300506032b65700321
         00a1db47b95184854ad12a0c1a354e418aace33aa0f2c662c00b3ac55de92f9359300506032b6570
         034100b723bc01eab0928e8b2b6c98de19cc3823d46e7d6987b032478fecfaf14537a1af14cc8be8
         29c6b73044101837eb4abc949565d86dce51cfae52ab82c152cb025820862a7e5ef147f9a5f4c512
         e1b6623cd66cd17a7272072bfe5b602ffe307ee0e9"
    );
    const PLAINTEXT_2: &[u8] = &hex!(
        "4118a11822822e4879f2a41b510c1f9b5840c3b5bd44d1e44a085c03d3aede4e1e6c11c572a1968c
         c3629b505f98c681608d3d1de793d1c40eb5dd5d89acf1966aea07022b48cdc99870ebc40374e8fa
         6e09"
    );
    const CIPHERTEXT_2: &[u8] = &hex!(
        "bc26dd270fe9c02c44ce3934794b1cc62ba22f05459f8d358c8d12275ac42c5f96ded5f13cc9084e
         5b201889a45e5a60a5562dc118619c3daa2fd9f4c9f4d6edad109dd4edf95962aafbaf9ab3f4a1f6
         b98f"
    );

    const TH_3: BytesHashLen =
        hex!("5b7df9b4f58f240ce0418e48191b5fff3a22b5ca57f669b16777996592e928bc");
    const PRK_4E3M: BytesHashLen =
        hex!("d584ac2e5dad5a77d14b53ebe72ef1d5daa8860d399373bf2c240afa7ba804da");
    const ID_CRED_I: &[u8] = &hex!("a11822822e48c24ab2fd7643c79f");
    const CRED_I: &[u8] = &hex!(
        "58f13081ee3081a1a003020102020462319ea0300506032b6570301d311b301906035504030c1245
         44484f4320526f6f742045643235353139301e170d3232303331363038323430305a170d32393132
         33313233303030305a30223120301e06035504030c174544484f4320496e69746961746f72204564
         3235353139302a300506032b6570032100ed06a8ae61a829ba5fa54525c9d07f48dd44a302f43e0f
         23d8cc20b73085141e300506032b6570034100521241d8b3a770996bcfc9b9ead4e7e0a1c0db353a
         3bdf2910b39275ae48b756015981850d27db6734e37f67212267dd05eeff27b9e7a813fa574b72a0
         0b430b"
    );
    const CONTEXT_3: &[u8] = &hex!(
        "a11822822e48c24ab2fd7643c79f58205b7df9b4f58f240ce0418e48191b5fff3a22b5ca57f669b1
         6777996592e928bc58f13081ee3081a1a003020102020462319ea0300506032b6570301d311b3019
         06035504030c124544484f4320526f6f742045643235353139301e170d32323033313630383234303
         05a170d3239313233313233303030305a30223120301e06035504030c174544484f4320496e697469
         61746f722045643235353139302a300506032b6570032100ed06a8ae61a829ba5fa54525c9d07f48d
         d44a302f43e0f23d8cc20b73085141e300506032b6570034100521241d8b3a770996bcfc9b9ead4e7
         e0a1c0db353a3bdf2910b39275ae48b756015981850d27db6734e37f67212267dd05eeff27b9e7a81
         3fa574b72a00b430b"
    );
    const MAC_3: BytesMacSig =
        hex!("39b127c130129afa30618c751329e637cc3734270d4b01258445a8ee02daa3bd");
    const SIG_STRUCTURE_3: &[u8] = &hex!(
        "846a5369676e6174757265314ea11822822e48c24ab2fd7643c79f59011558205b7df9b4f58f240c
         e0418e48191b5fff3a22b5ca57f669b16777996592e928bc58f13081ee3081a1a003020102020462
         319ea0300506032b6570301d311b301906035504030c124544484f4320526f6f7420456432353531
         39301e170d3232303331363038323430305a170d3239313233313233303030305a30223120301e06
         035504030c174544484f4320496e69746961746f722045643235353139302a300506032b65700321
         00ed06a8ae61a829ba5fa54525c9d07f48dd44a302f43e0f23d8cc20b73085141e300506032b6570
         034100521241d8b3a770996bcfc9b9ead4e7e0a1c0db353a3bdf2910b39275ae48b756015981850d
         27db6734e37f67212267dd05eeff27b9e7a813fa574b72a00b430b582039b127c130129afa30618c
         751329e637cc3734270d4b01258445a8ee02daa3bd"
    );
    const PLAINTEXT_3: &[u8] = &hex!(
        "a11822822e48c24ab2fd7643c79f584096e1cd5fceadfac1b5af819443f70924f5719955957fd026
         55beb4775e1a73186a0d1d3ea683f08f8d03dcecb9cf154e1c6f555a1e12ca118ce42bdba6878907"
    );
    const K_3: BytesCcmKeyLen = hex!("da195e5f648ac63b0e8fb0c455205139");
    const IV_3: BytesCcmIvLen = hex!("38d8c64c56255affa449f4bed7");
    const MESSAGE_3: &[u8] = &hex!(
        "585825c345884aaaeb22c527f9b1d2b6787207e0163c69b62a0d43928150427203c31674e4514ea6
         e383b566eb29763efeb0afa518776ae1c65f856d84bf32af3a7836970466dcb71f76745d39d3025e
         7703e0c032ebad51947c"
    );

    const TH_4: BytesHashLen =
        hex!("0eb868f263cf3555dccd396dd8dec29d3750d599be42d5a41a5a37c896f294ac");
    const PRK_OUT: BytesHashLen =
        hex!("b744cb7d8a87cc0447c3350e165b250dab12ec453325abb922b30307e5c368f0");
    const PRK_EXPORTER: BytesHashLen =
        hex!("2aaec8fc4ab3bc3295def6b551051a2fa561424db301fa84f642f5578a6df51a");
    const OSCORE_MASTER_SECRET: [u8; 16] = hex!("1e1c6beac3a8a1cac435de7e2f9ae7ff");
    const OSCORE_MASTER_SALT: [u8; 8] = hex!("ce7ab844c0106d73");

    fn c_r() -> ConnId {
        ConnId::from_slice(&[0x18]).unwrap()
    }

    #[test]
    fn prk_2e_matches() {
        let prk_2e = hkdf_extract(&mut default_crypto(), &TH_2, &G_XY);
        assert_eq!(prk_2e, PRK_2E);
    }

    #[test]
    fn prk_chain_collapses_for_signatures() {
        assert_eq!(PRK_3E2M, PRK_2E);
        assert_eq!(PRK_4E3M, PRK_3E2M);
    }

    #[test]
    fn context_2_matches() {
        let context =
            encode_kdf_context(Some(c_r()), ID_CRED_R, &TH_2, CRED_R, &EadItems::new()).unwrap();
        assert_eq!(context.as_slice(), CONTEXT_2);
    }

    #[test]
    fn mac_2_matches() {
        let mac_2: BytesMacSig = compute_mac_2(
            &mut default_crypto(),
            &PRK_3E2M,
            c_r(),
            ID_CRED_R,
            CRED_R,
            &TH_2,
            &EadItems::new(),
        )
        .unwrap();
        assert_eq!(mac_2, MAC_2);
    }

    #[test]
    fn sig_structure_2_matches() {
        let sig_structure =
            encode_sig_structure(ID_CRED_R, &TH_2, CRED_R, &EadItems::new(), &MAC_2).unwrap();
        assert_eq!(sig_structure.as_slice(), SIG_STRUCTURE_2);
    }

    #[test]
    fn plaintext_2_matches() {
        let plaintext_2 =
            encode_plaintext_2(c_r(), Some((ID_CRED_R, &SIG_2.into())), &EadItems::new()).unwrap();
        assert_eq!(plaintext_2.as_slice(), PLAINTEXT_2);
    }

    #[test]
    fn ciphertext_2_matches() {
        let plaintext_2 = BufferCiphertext2::new_from_slice(PLAINTEXT_2).unwrap();
        let ciphertext_2 =
            encrypt_decrypt_ciphertext_2(&mut default_crypto(), &PRK_2E, &TH_2, &plaintext_2);
        assert_eq!(ciphertext_2.as_slice(), CIPHERTEXT_2);
    }

    #[test]
    fn plaintext_2_x5t_is_unsupported() {
        let plaintext_2 = BufferPlaintext2::new_from_slice(PLAINTEXT_2).unwrap();
        assert!(matches!(
            decode_plaintext_2_sig(&plaintext_2, LAKESuite::CipherSuite2),
            Err(LAKEError::ParsingError)
        ));
    }

    #[test]
    fn th_3_matches() {
        let plaintext_2 = BufferPlaintext2::new_from_slice(PLAINTEXT_2).unwrap();
        let th_3 = compute_th_3(&mut default_crypto(), &TH_2, &plaintext_2, Some(CRED_R));
        assert_eq!(th_3, TH_3);
    }

    #[test]
    fn context_3_matches() {
        let context = encode_kdf_context(None, ID_CRED_I, &TH_3, CRED_I, &EadItems::new()).unwrap();
        assert_eq!(context.as_slice(), CONTEXT_3);
    }

    #[test]
    fn mac_3_matches() {
        let mac_3: BytesMacSig = compute_mac_3(
            &mut default_crypto(),
            &PRK_4E3M,
            &TH_3,
            ID_CRED_I,
            CRED_I,
            &EadItems::new(),
        )
        .unwrap();
        assert_eq!(mac_3, MAC_3);
    }

    #[test]
    fn sig_structure_3_matches() {
        let sig_structure =
            encode_sig_structure(ID_CRED_I, &TH_3, CRED_I, &EadItems::new(), &MAC_3).unwrap();
        assert_eq!(sig_structure.as_slice(), SIG_STRUCTURE_3);
    }

    #[test]
    fn plaintext_3_matches() {
        let plaintext_3 =
            encode_plaintext_3(Some((ID_CRED_I, &SIG_3.into())), &EadItems::new()).unwrap();
        assert_eq!(plaintext_3.as_slice(), PLAINTEXT_3);
    }

    #[test]
    fn plaintext_3_x5t_is_unsupported() {
        let plaintext_3 = BufferPlaintext3::new_from_slice(PLAINTEXT_3).unwrap();
        assert!(matches!(
            decode_plaintext_3_sig(&plaintext_3, LAKESuite::CipherSuite2),
            Err(LAKEError::ParsingError)
        ));
    }

    #[test]
    fn k_3_iv_3_match() {
        let (k_3, iv_3) = compute_k_3_iv_3(&mut default_crypto(), &PRK_3E2M, &TH_3);
        assert_eq!(k_3, K_3);
        assert_eq!(iv_3, IV_3);
    }

    #[test]
    fn message_3_matches() {
        let plaintext_3 = BufferPlaintext3::new_from_slice(PLAINTEXT_3).unwrap();
        let message_3 =
            encrypt_message_3(&mut default_crypto(), &PRK_3E2M, &TH_3, &plaintext_3, None).unwrap();
        assert_eq!(message_3.as_slice(), MESSAGE_3);
    }

    #[test]
    fn message_3_decrypts() {
        let message_3 = BufferMessage3::new_from_slice(MESSAGE_3).unwrap();
        let plaintext_3 =
            decrypt_message_3(&mut default_crypto(), &PRK_3E2M, &TH_3, &message_3, None).unwrap();
        assert_eq!(plaintext_3.as_slice(), PLAINTEXT_3);
    }

    #[test]
    fn th_4_matches() {
        let plaintext_3 = BufferPlaintext3::new_from_slice(PLAINTEXT_3).unwrap();
        let th_4 = compute_th_4(
            &mut default_crypto(),
            &TH_3,
            CRED_I,
            Th4Input::Stat {
                plaintext_3: &plaintext_3,
            },
        )
        .unwrap();
        assert_eq!(th_4, TH_4);
    }

    #[test]
    fn prk_out_and_exporter_match() {
        let mut crypto = default_crypto();
        let prk_out: BytesHashLen = lake_kdf_owned(&mut crypto, &PRK_4E3M, 7u8, &TH_4);
        assert_eq!(prk_out, PRK_OUT);

        let prk_exporter: BytesHashLen = lake_kdf_owned(&mut crypto, &prk_out, 10u8, &[]);
        assert_eq!(prk_exporter, PRK_EXPORTER);

        let master_secret: [u8; 16] = lake_kdf_owned(&mut crypto, &prk_exporter, 0u8, &[]);
        assert_eq!(master_secret, OSCORE_MASTER_SECRET);

        let master_salt: [u8; 8] = lake_kdf_owned(&mut crypto, &prk_exporter, 1u8, &[]);
        assert_eq!(master_salt, OSCORE_MASTER_SALT);
    }
}
