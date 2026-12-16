"""Zstandard bitstreams, entropy tables and frame decoding contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("zrip_core", "zrip_decode")
    expected = {
        "error::ZstdError": "Compress1 Decompress1",
        "error::CompressError": "OutputTooSmall InvalidLevel1 InvalidDictionary",
        "error::DecompressError": ("BadMagic BadFrameHeader BadBlockHeader BadBlockType CorruptLiterals CorruptSequences "
                "BlockTooLarge InvalidOffset FrameSizeMismatch BadFseTable BadHuffmanWeights BadHuffmanStream "
                "WindowTooLarge:requested,max OutputTooSmall ChecksumMismatch:expected,got "
                "DictMismatch:expected,got DictRequired InvalidDictionary InputExhausted ExtraBytes"),
        "bitstream::reader::BitReader": "named data pos bit_pos",
        "bitstream::reader_reverse::ReverseBitReader": "named data container bits_consumed ptr limit_ptr",
        "bitstream::writer::BitWriter": "named buf bits bits_used pos",
        "fse::decode::FseState": "named table state",
        "fse::encode::FseEncodeTable": "named symbol_tt state_table accuracy_log",
        "fse::encode::SymbolTransform": "named delta_nb_bits delta_find_state",
        "fse::encode::FseEncodeState": "named table state",
        "fse::FseDecodeEntry": "named base_line num_bits symbol",
        "fse::FseSeqDecodeEntry": "named base_line num_bits extra_bits baseline_value",
        "huffman::encode::HuffmanEncodeTable": "named num_bits celt description table_log",
        "huffman::encode::Description": "named bytes len",
        "huffman::encode::WeightBits": "named buf len acc used",
        "huffman::HuffmanDecodeEntry": "named symbol num_bits",
        "xxhash::Xxh64State": "named v1 v2 v3 v4 total_len buf buf_used large seed",
        "block::BlockType": "Raw Rle Compressed",
        "block::BlockHeader": "named last_block block_type block_size",
        "frame::header::FrameHeader": "named window_size frame_content_size dict_id content_checksum single_segment header_size",
        "push::Status": "NeedsInput NeedsOutput Finished",
        "push::Progress": "named consumed produced status",
        "sequence::Sequence": "named literal_length offset match_length",
        "dict::Dictionary": "named id content huf_table of_table ml_table ll_table rep_offsets",
        "exec::SequenceOutputScope": "named output_base max_block_output",
        "exec::SeqBits": "named left",
        "exec::Word": "named container avail pos",
        "exec::SeqDecoder": "named ll_state of_state ml_state rep",
        "fast_vec::Literals": "named fast len",
        "fast_vec::SeqOut": "named buf op",
        "frame_state::AfterBlock": "Block Checksum FrameEnd",
        "frame_state::FrameState": ("named ws seq_tables rep_offsets hasher max_output max_window bytes_output frame_content_size "
                "frame_bytes dict dict_frame_started history history_len block_start window_size full_room"),
        "literals::LiteralsBlockType": "Raw Rle Compressed Treeless",
        "literals::LiteralsAt": "Buffer1 Block:start,len",
        "push::Unit": ("Magic Descriptor Header:size SkipSize Skip:remaining BlockHeader Raw:size,last Rle:size,last "
                "Compressed:size,last Checksum Failed"),
        "push::PushDecoder": "named frame unit stage output_pos output_end frame_done at_frame_end error",
        "push::SliceSink": "named buf pos",
        "push::UninitSink": "named buf pos",
        "seq_table::BitCount": ("B0: B1: B2: B3: B4: B5: B6: B7: B8: B9: B10: B11: B12: B13: B14: B15: B16: B17: B18: B19: B20: B21: B22: B23: B24: B25: "
                "B26: B27: B28: B29: B30: B31:"),
        "seq_table::SeqEntry": "named base_line num_bits extra_bits baseline_value",
        "seq_table::SeqTable": "named initialized data",
        "seq_table::Extra": "Tables2 Offset",
        "sequences::ActiveSeqTables": "named ll of ml ll_accuracy of_accuracy ml_accuracy",
        "sequences::SequenceDecodeTables": ("named ll_table ll_accuracy ll_source of_table of_accuracy of_source ml_table ml_accuracy "
                "ml_source ll_set of_set ml_set"),
        "sequences::TableSource": "Predefined Dict Own",
        "BlockDecodeWorkspace": ("named literal_buf huf_table huf_table_log huf_pairs huf_pairs_valid huf_rows huf_rows_valid "
                "huf_valid huf_all_weights huf_weights huf_last_weights huf_last_weights_valid huf_last_header "
                "huf_last_header_valid fse_dist fse_build_buf seq_tables seq_table_header seq_table_cache "
                "seq_table_cache_tables_current seq_table_cache_wanted cached_dict_tables cached_dict_rep "
                "cached_dict_huf huf_is_dict"),
    }
    check_layouts(arch, out, crates, expected)
    names = ("errorSize errorHeader errorKind cold write64 readBits reverseReader refill distribution "
             "encodeTable symbol fseParse fseSerialize fseWrite normalize decodeTable rows single rowTable "
             "rowLookup pairs tail four partition finishFast histogram fromDecode estimate encodeFour "
             "encodeStream encodeN lengths limitHeight depths rank describe compress frequency put finish "
             "byteCounts entries direct directInto compressed compressedInto huffman tables fill runs rounds "
             "stripe xxh update digest header frameSize dictionary dictHuffman dictFse room decode sequences "
             "newVec execute literals executeCold wildLiterals chunk wildMatch frameHeader append reset "
             "beginFrame dictCheck blockHeader grow decodeInner account rawHeader compressedHeader resolve "
             "workspace streams push stage pushFinish run step endBlock fillSeq buildSeq seqEntry cloneSeq "
             "startDict forBlock forEntry seqCount offset seqTables cache cacheDict initHuff initSeq").split()
    return certify(arch, out, files, "zstddecode", "ZstdDecode", "ZstdConstants", crates, 17, names,
                   ("rowLookup", "four", "workspace", "streams", "seqTables"))
