"""Fetch engine arithmetic, protocol framing and account database checks."""
import re
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def check_round(code, block):
    # RFC 8439 sections 2.1 and 2.3. Distinct in-range lanes. Follow the
    # straight-line success edges and track expressions, not sampled words.
    lanes = dict(zip("2345", "abcd"))
    regs = {}
    for index, line in enumerate(code.splitlines()):
        if line.endswith("return;"):
            line = line[:-7]
        else:
            edge = re.search(r" -> \[(?:success|return): bb(\d+), unwind unreachable\];$", line)
            if not edge or int(edge[1]) != index+1:
                raise ValueError("quarter round control flow")
            line = line[:edge.start()]
        for op in line.rstrip("; ").split("; "):
            if op.startswith("assert(") or " = Lt(" in op:
                continue  # bounds checks are pinned by the graph comparison
            if m := re.fullmatch(r"(_\d+) = copy \(\*_1\)\[_([2-5])\]", op):
                regs[m[1]] = lanes[m[2]]
            elif m := re.fullmatch(r"\(\*_1\)\[_([2-5])\] = move (_\d+)", op):
                lanes[m[1]] = regs[m[2]]
            elif m := re.fullmatch(r"(_\d+) = (BitXor|core::num::<impl u32>::wrapping_add)\(move (_\d+), move (_\d+)\)", op):
                regs[m[1]] = ("xor" if m[2] == "BitXor" else "add", regs[m[3]], regs[m[4]])
            elif m := re.fullmatch(r"(_\d+) = core::num::<impl u32>::rotate_left\(move (_\d+), const (\d+)_u32\)", op):
                regs[m[1]] = ("rol", regs[m[2]], int(m[3]))
            else:
                raise ValueError(op)
    a, b, c, d = "abcd"
    for r, s in [(16, 12), (8, 7)]:
        a = ("add", a, b)
        d = ("rol", ("xor", d, a), r)
        c = ("add", c, d)
        b = ("rol", ("xor", b, c), s)
    calls = [list(map(int, re.findall(r"const (\d+)_usize", row)))
             for row in block.splitlines() if " = chacha_qr(" in row]
    schedule = [[4*j + (i + diagonal*j) % 4 for j in range(4)]
                for diagonal in (0, 1) for i in range(4)]
    if tuple(lanes.values()) != (a,b,c,d) or calls != schedule:
        raise ValueError("quarter round or lane schedule")


def validate(arch, files, out):
    crates = ("rustbox_fetch", "rustbox_accounts")
    check_layouts(arch, out, crates, {
        "database::Pending": "tuple 0",
        "ed25519::GeP3": "named x y z t",
        "ed25519::KeyPair": "named pk sk",
        "http_client::Scheme": "Http Https",
        "http_client::ParsedUrl": "named scheme userinfo host is_ipv6_literal port explicit_port path_and_query path_only",
        "http_client::RedirectRelation": "SameOrigin CrossOrigin SchemeDowngrade",
        "http_client::HttpResponseHead": "named status headers",
        "http_client::BufferedReader": "named transport buf pos filled wire_bytes",
        "http_client::BodyFraming": "Empty ContentLength1 Chunked UntilEof",
        "http_client::BodyDisposition": "Deliver Discard",
        "tls13::TlsConfig": "named server_name ca_pem alpn now_unix_sec",
        "tls13::TlsTrustStore": "named roots",
        "tls13::Poly1305State": "named r h pad buf buf_len",
        "tls13::AesGcmPrecomputed": "named nr rk_bs ghash_h",
        "tls13::EcUint": "named limbs",
        "tls13::EcMont": "named m r2 one m0_inv active",
        "tls13::HashAlg": "Sha256: Sha384: Sha512:",
        "tls13::JacPt": "named x y z inf",
        "tls13::PubKey": "Rsa:n,e EcP2561 EcP3841",
        "tls13::SigAlg": "RsaPkcs11 RsaPss2 Ecdsa1",
        "tls13::SanEntry": "Dns1 Ip41 Ip61",
        "tls13::CipherSuite": "Aes128GcmSha256: Aes256GcmSha384: ChaCha20Poly1305Sha256:",
        "tls13::PrecomputedAead": "AesGcm1 ChaCha201",
        "tls13::TrafficKeys": "named aead iv seq",
        "tls13::Tls13ClientStream": "named io suite client_app_secret server_app_secret client_app_keys "
                                    "server_app_keys read_buf read_pos record_buf write_buf post_hs_buf key_updates_seen eof",
    })
    names = ("equal32 encodeEd selectEd scalarEd powerEd decodeEd canonical reduce mulAdd sign seed "
             "publicKey validate port percent parse host normalize redirect fill header line exactBody crlf "
             "head decimal chunk framing exchange sink equal swap subtract multiply coefficient inverse "
             "pack ladder base hmac expand label quarter block xorBlock xorStream polyNew process "
             "polyUpdate polyFinish swapBits ortho packFour unpackFour xtime fieldMul square sbox "
             "subWord shiftRows mixColumns aesDrop aesNew encrypt counter sealBlock openBlock mulHash ghash "
             "hashBlock fromBytes toBytes compare subtractLimbs bitLength active subActive montNew "
             "addMont subMont mulMont fromMont powMont rsaBytes rsaExp pkcs mask pss ecAdd ecdsa tlv "
             "hashOid positive params sigAlg digits time spki commonName certificate pem pemArg pemByte "
             "dnsPattern matchName matchArg matchIp matchDns signature constraint ipFour ipSix constraints "
             "constraintArg constraintName constraintIp chainStep chain extract recordSeal recordOpen "
             "keyDrop trafficDrop nonce readExact record decrypt hello serverHello alpn certMessage "
             "connect connectArg write read post database update run dispatch appCommand commandArg account "
             "password switchUser").split()
    scope = ("add aes_sub_word_ct build_client_hello cert_matches_server_name chacha20_block "
             "chacha20_xor_in_place chacha_qr check_ca_constraints ct_eq ct_eq32 database decode_point "
             "decrypt_inner_record_in_place determine_body_framing dispatch dns_name_matches_constraint "
             "dns_pattern_matches ec_add ecdsa_verify_curve ed25519 execute_http11_exchange extract_cn "
             "fe_cswap fe_inv fe_mul fe_mul_a24 fe_pack fe_pow22523 fe_sub ge_cselect ge_scalarmult_ct "
             "gf128_mul gf256_mul_bs gf256_sq_bs ghash hkdf_expand hkdf_expand_label hmac_slices "
             "http_client io_read_exact ip4_matches_constraint ip6_matches_constraint "
             "is_canonical_pos_der_int limbs_cmp limbs_from_be_bytes limbs_sub_in_place "
             "limbs_to_be_bytes mgf1 mix_columns_bs normalize_dot_segments ortho64 pack_64bytes_bs "
             "parse_2_digits parse_ca_pem parse_certificate_msg parse_chunk_size_line "
             "parse_encrypted_extensions_alpn parse_hash_oid parse_port_strict parse_pss_params "
             "parse_response_head parse_server_hello parse_sig_alg parse_spki parse_u64_decimal_strict "
             "parse_x509_cert parse_x509_time password percent_decode read_der_tlv read_tls_record_into "
             "resolve_redirect_url rsa_mod_exp_padded rsa_verify_pkcs1_digest rsa_verify_pss run sbox_bs "
             "sc_is_canonical sc_muladd sc_reduce_512 shift_rows_bs swap_bits switch tls13 "
             "unpack_64bytes_bs update validate_rsa_bytes verify_cert_chain verify_chain_dfs "
             "verify_signature_with_pubkey x25519 x25519_base xor_keystream_block xtime_bs").split()
    files = [p for p in files if p.name.startswith(("rustbox_fetch-", "rustbox_accounts-"))]
    fetch, = [p for p in files if p.name.startswith("rustbox_fetch-")]
    rounds = {s.split("(")[0]: graph(b) for _, s, b in bodies(fetch.read_text())
              if s.startswith(("fn chacha_qr(", "fn chacha20_block("))}
    check_round(rounds["fn chacha_qr"], rounds["fn chacha20_block"])
    return certify(arch, out, files, "fetchaccounts", "FetchAccounts", "FetchAccountsConstants",
                   crates, 97, names, ["database"], scope)
