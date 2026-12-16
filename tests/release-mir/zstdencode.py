"""Zstandard match search and compression contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("zrip_encode",)
    expected = {
        "block_encoder::PackedSeq": "named extra_bits ll_c ml_c of_c extra_nbits",
        "block_encoder::SeqFreqs": "named ll ml of extra_bits",
        "block_encoder::DictEntropy": "named huffman ll of ml repeat_cost",
        "block_encoder::RepeatCost": "named code final_states",
        "block_encoder::HuffmanPrev": "None Dict Slot1",
        "block_encoder::BlockEncodeWorkspace": ("named lit_buf lit_len lit_section pred_seq cust_seq repeat_seq huf_concat packed_seqs "
                "num_packed seq_freqs custom_seq_tables huffman huffman_prev dict dict_seq"),
        "block_encoder::SymbolTT": "named delta_nb_bits delta_find_state",
        "block_encoder::FseEncodeTable": "named symbol_tt state_table table_size table_log present",
        "block_encoder::PredefinedEncodeTables": "named ll ml of",
        "block_encoder::TableMode": "Compressed Rle1",
        "block_encoder::TableEnc": "named mode enc_table header dist log",
        "block_encoder::CustomSeqTables": "named ll of ml",
        "chain::Match": "named length distance",
        "chain::PriceModel": "named ll ml of lit_byte",
        "dfast::Hit": "Rep1 Long:m,hl1 Short:m,v1,hl1,idxl1",
        "frame_state::EncodeState": ("named base_params params stale_params rep_offsets checksum hasher workspace dict dict_entropy "
                "first_block hash_table hash_long sequences window_buf block_start tables_ready skip "
                "stale_window"),
        "primitives::BitstreamScratch": "named buf base",
        "push::EndOp": "Continue Flush End",
        "push::PushEncoder": "named frame level opts pending pending_pos header_written frame_done error",
        "strategy::Strategy": "Fast DFast Lazy Optimal",
        "strategy::LdmParams": "named hash_log bucket_size_log min_match_length hash_rate_log",
        "strategy::LevelParams": ("named strategy window_log hash_log chain_log search_log min_match target_length search_strength "
                "force_raw_literals"),
        "strategy::ShortSearch": "named min_match search_strength hash_slack",
        "strategy::BlockPolicy": "named custom_tables max_literal_entropy_fp8 max_matched_literal_entropy_fp8",
        "strategy::DfastSkip": "named enabled sparse",
        "strategy::Options": "named window_log no_content_checksum",
        "table::MatchTable": "named entries zeroed",
    }
    check_layouts(arch, out, crates, expected)
    names = ("dictEntropy repeatCost canWin sequence startFrame frameDict slots build distribution transition "
             "initState predef block commit literalBlock rawBlock pack over literals hufHeader bitstream price "
             "cost serialize describe custom tbl estimate mask fseBits insert prefill zeroSlots reduce "
             "findMatch collect bestAt advanceRep lazyBlock fromBytes fromSeq evaluate fillCosts fillHist "
             "optimal doubleFast afterMatch prefillHashes zeroShort zeroLong fastBlock countBack repeatLoop "
             "prefillHash zeroPosition hashVal insertHash frame onePass ready takeInput blockInner assertRep "
             "coldPanic flush writeByte finish slicePut uninitPut withSink toVec run advance pass reduceHash "
             "debugFits paramsSize paramsPrefix shortSearch rawLimit policy params window clear cleared "
             "frameHeader contentSize incompressible sample addCounts").split()
    return certify(arch, out, files, "zstdencode", "ZstdEncode", "ZstdEncoderConstants", crates, 10, names)
