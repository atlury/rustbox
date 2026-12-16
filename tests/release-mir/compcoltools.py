"""Compcol stream and compression contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("compcol",)
    expected = {
        "error::Error": ("Corrupt UnexpectedEnd OutputTooSmall BadHeader InvalidBlockType InvalidHuffmanTree "
                "InvalidDistance ChecksumMismatch TrailerMismatch Unsupported OutputLimitExceeded NeedDictionary"),
        "traits::Progress": "named consumed written",
        "traits::Status": "InputEmpty OutputFull StreamEnd",
        "traits::RawProgress": "named consumed written done",
        "bits::BitReader": "named acc nbits",
        "checksum::Adler32": "named a b",
        "checksum::Crc32": "named state",
        "huffman::CanonicalDecoder": "named counts symbols first_code first_idx max_length lut",
        "deflate::decoder::DecoderConfig": "named dictionary window_size",
        "deflate::decoder::DynamicLensWork": "named cl_dec hlit_count hdist_count lengths pos prev_len sub",
        "deflate::decoder::DynLenSub": "Symbol RepeatPrev RepeatZeroShort RepeatZeroLong",
        "deflate::decoder::Tables": "named lit dist fixed",
        "deflate::decoder::HuffmanPhase": ("NextSymbol LengthExtra:base_length,extra_bits DistanceSymbol:length "
                "DistanceExtra:length,base_dist,extra_bits EmittingMatch:distance,remaining PendingLiteral1"),
        "deflate::decoder::DecState": ("BlockHeader StoredAlign StoredLength Stored:remaining DynamicHeader "
                "DynamicHCLENLengths:hlit,hdist,hclen,idx,cl_lens DynamicCodeLengthsData1 HuffmanBlock1 Done"),
        "deflate::decoder::FastExit": "Margin EndOfBlock Stopped1",
        "deflate::decoder::Decoder": ("named bit_reader window win_cap area hist_end pending deferred window_size tables state "
                "last_block poisoned stop_at_block block_ended dictionary"),
        "deflate::encoder::Strategy": "Default Filtered HuffmanOnly Rle Fixed",
        "deflate::encoder::EncoderConfig": "named level max_distance strategy mem_level",
        "deflate::encoder::LevelParams": "named max_chain nice_match good_match use_lazy max_lazy",
        "deflate::encoder::SymSink": "named syms lit_freq dist_freq",
        "deflate::encoder::BitWriter": "named acc nbits",
        "deflate::encoder::ClSymbol": "named sym extra_value extra_bits",
        "deflate::encoder::EncState": "Accepting Emitting Done",
        "deflate::encoder::Encoder": ("named window cursor window_start_abs match_finder block_symbols block_start bit_writer "
                "out_buffer out_pos state final_emitted params level strategy block_size dictionary lit_freq "
                "dist_freq lit_lengths dist_lengths cl_lengths cl_freq rle_buf combined_lengths hlit_count "
                "hdist_count hclen_count"),
        "deflate::inftable::Alphabet": "LitLen Dist",
        "deflate::inftable::Table": "named root sub max_len",
        "deflate::lz77::MatchFinder": "named head prev max_distance hash_shift",
        "zlib::DecoderConfig": "named dictionary",
        "zlib::DecPhase": "Header DictId NeedDict Deflate Trailer Done",
        "zlib::Decoder": ("named inner adler header header_idx dictionary dictid dictid_idx trailer trailer_idx phase "
                "stop_at_block poisoned"),
        "gzip::full::EncoderConfig": "named level",
        "gzip::full::DecPhase": "FixedHeader ExtraLen ExtraData Name Comment HeaderCrc Deflate Trailer BetweenMembers Done",
        "gzip::full::Decoder": ("named inner crc isize_count header_bytes header_idx flg aux_idx aux_xlen aux_remaining trailer "
                "trailer_idx hcrc hcrc_field multi_member stop_at_block phase poisoned"),
        "gzip::full::EncPhase": "Header Deflate Trailer Done",
        "gzip::full::Encoder": "named inner crc isize_count header header_idx trailer trailer_idx phase",
        "lzma::engine::EncoderParams": "named max_chain nice_match nice_len opt_window",
        "lzma::engine::RangeEncoder": "named low range cache cache_size out",
        "lzma::engine::LengthCoderEnc": "named choice choice2 low mid high",
        "lzma::engine::LzmaEncCore": ("named is_match is_rep is_rep0 is_rep1 is_rep2 is_rep0_long dist_slot dist_special dist_align "
                "lit len_coder rep_len_coder state rep0 rep1 rep2 rep3 pos_mask lit_pos_mask lc rc output_pos"),
        "lzma::engine::PriceSnapshot": "named core prices",
        "lzma::engine::Decision": "Literal Match2 Rep2 ShortRep",
        "lzma::engine::OptNode": "named price prev_pos decision",
        "lzma::engine::NodeState": "named state reps",
        "lzma::engine::Optimizer": "named opt st matches decisions",
        "lzma::engine::LenPriceCache": ("named match_len rep_len match_valid rep_valid match_high rep_high match_high_valid "
                "rep_high_valid dist_full dist_slot dist_align dist_valid"),
        "lzma::kernel::Props": "named lc lp pb",
        "lzma::kernel::LenProbs": "named choice choice2 low mid high",
        "lzma::kernel::Probs": ("named is_match is_rep0_long is_rep is_rep0 is_rep1 is_rep2 dist_slot dist_special dist_align "
                "len rep_len"),
        "lzma::kernel::Out": "named buf pos end pos_off vfloor dict_size ring",
        "lzma::kernel::Stop": "Input Full Limit Marker",
        "lzma::kernel::Limits": "named margin hard_left stop_at_limit exact_end marker_ok decode_when_full",
        "lzma::kernel::LzmaDec": "named probs lit lc lp_mask pb_mask state reps range code in_pos pending_len pending_lit",
        "lzma::kernel::Window": "named buf dict_size slack pos full pos_off",
        "lzma::match_finder::HashChain": "named head head_mask hash_mask grow_at prev prev_mask",
        "lzma::match_finder::BinTree": ("named hash3 hash4 hash4_shift son cyc_mask max_back next depth nice skip_keep walks "
                "sample_nodes sample_same branchy"),
        "lzma::match_finder::Walk": "named pi cur_s max_dist len_limit root depth",
        "lzma2_internal::lzma2_decoder::OutputMode": "named contiguous written",
        "lzma2_internal::lzma2_decoder::LzmaCore": "named dec win since_reset ahead",
        "lzma2_internal::lzma2_encoder::Lzma2Chunk": "named uncomp_len reset_dict reset_state body",
        "lzma2_internal::lzma2_encoder::Lzma2StreamEncoder": "named core hc hc_cap_hint bt dict_size params win win_base pos appended first need_state_reset",
        "xz::filters::BcjKind": "X861 Ppc Ia64: Arm ArmThumb Sparc Arm64: RiscV",
        "xz::filters::Filter": "Delta1 Bcj:kind,ip",
        "xz::filters::Stage": "named filter done",
        "xz::filters::FilterChain": "named stages buf out_pos",
        "xz::BlockCheck": "Unverified Crc321 Crc641 Sha2561",
        "xz::EncoderConfig": "named level",
        "xz::DecoderConfig": "named max_dict_size",
        "xz::EncPhase": "StreamHeader BlockHeader Body DrainPending BlockTrailer Tail Done",
        "xz::Branch": [["X86", "4", "unit"], ["Arm64", "10", "unit"]],
        "xz::Encoder": ("named branch filter phase pending pending_idx stream staged_input stream_finished check "
                "uncompressed_total compressed_payload_bytes block_header_len enc_params dict_size"),
        "xz::DecPhase": ("StreamHeader BlockOrIndex BlockHeader Lzma2Control Lzma2Data Lzma2CompHeader Lzma2CompBuffer "
                "Lzma2CompDrain BlockPadding BlockCheck Index StreamFooter StreamPadding Done"),
        "xz::Decoder": ("named phase scratch scratch_want check_id block_header_size chunk_remaining "
                "block_header_size_seen block_compressed_seen block_uncompressed_seen block_compressed_declared "
                "block_uncompressed_declared check blocks index_buf index_records_remaining index_records_total "
                "index_pos lzma2_dict_size lzma_core expecting_block_first_chunk lzma2_need_props comp_ctrl "
                "comp_uncomp_size comp_size comp_buf comp_produced comp_range_ready comp_truncated last_props "
                "filters stream_padding finishing max_dict_size mode out_blocked poisoned"),
        "lz4::block::FastTable": "named slots",
        "lz4::block::OptStep": "named litlen match_pos match_len",
        "lz4::frame::BlockMaxSize": "Max64KB Max256KB Max1MB Max4MB",
        "lz4::frame::LZ4Frame": "unit",
        "lz4::frame::EncoderConfig": "named block_max_size block_independence block_checksum content_checksum level favor_decode",
        "lz4::frame::DecoderConfig": "named multi_frame",
        "lz4::frame::XxHash32": "named total_len v1 v2 v3 v4 buf buf_len primed",
        "lz4::frame::EncPhase": "Header Buffering Flushing Terminating Done",
        "lz4::frame::Encoder": ("named cfg block_size hist block_start table staged staged_idx raw_from raw_to tail tail_len "
                "phase content_hash"),
        "lz4::frame::DecPhase": ("Magic SkippableSize SkippableData FlgBd DescriptorTail Hc BlockSize BlockData BlockChecksum "
                "Decode Draining ContentChecksum BetweenFrames Done"),
        "lz4::frame::Decoder": ("named phase accum accum_len accum_need flg bd desc_remaining descriptor block_max "
                "block_independent block_checksum content_checksum cur_block_len cur_block_uncompressed "
                "compressed hist decoded_idx content_hash content_size content_count multi_frame skip_remaining "
                "poisoned"),
        "bzip2::bits::BitReader": "named buf bit_pos",
        "bzip2::bits::BitWriter": "named out acc nbits last_n",
        "bzip2::bwt::InverseBufs": "named links",
        "bzip2::crc::Crc32": "tuple 0",
        "bzip2::decoder::DecoderConfig": "named multi_stream",
        "bzip2::decoder::Phase": "Header BlockOrEnd Symbols DrainDecoded StreamCrc BetweenStreams Done",
        "bzip2::decoder::BlockDecode": ("named stored_crc randomised origin alphabet selectors tables max_len l_column mtf group_idx "
                "symbols_in_group zero_run zero_weight"),
        "bzip2::decoder::BlockOut": "named data pos last run repeat crc stored_crc",
        "bzip2::decoder::Decoder": ("named config in_buf bit_pos out block combined_crc level spare_column inverse_bufs spare_out "
                "phase poisoned finishing retry_at output_limit output_produced"),
        "bzip2::encoder::EncoderConfig": "named level",
        "bzip2::encoder::Phase": "Accepting Flushed Done",
        "bzip2::encoder::Encoder": ("named config work_factor block nblock block_crc in_ch in_len out out_idx header_written "
                "combined_crc bw phase sais_ws l_buf mtf_buf sym_buf"),
        "bzip2::huffman::DecodeTable": "named base limit perm fast",
        "bzip2::mtf_ops::Encoder": "named list pos ranked",
        "bzip2::mtf_ops::DecodeList": "named list",
        "bzip2::sais::Workspace": "named w sa scratch",
        "bzip2::sais::Types": "tuple 0",
        "bzip2::sais::Scratch": "named types counts bkt radix stack keys deep next depth",
        "bzip2::sais::Direct": "named cyc n budget stack keys deep deep_count next depth",
        "bcj::arch::X86": "unit",
        "bcj::arch::X86State": "named prev_mask prev_pos seen",
        "bcj::arch::Arm": "unit",
        "bcj::arch::ArmThumb": "unit",
        "bcj::arch::Arm64": "unit",
        "bcj::arch::Ppc": "unit",
        "bcj::arch::Sparc": "unit",
        "bcj::arch::Ia64": "unit",
        "bcj::arch::RiscV": "unit",
        "bcj::NoState": "unit",
        "bcj::BcjEncoder": "named hold pending head ip state _arch",
        "delta::Decoder": "named buf dist pos",
    }
    check_layouts(arch, out, crates, expected)
    names = ("fromLengths huffmanDecode canonical windowCapacity config copyMatch unfeed overlap fastCopy "
             "rawDecode rawFinish fail decodeInto fastHuffman tailHuffman windowCopy deflateStep literal "
             "matched rleLengths histCost extraBits payload emit emitPart huffLengths drain lzPass literalPass "
             "rlePass stored dynamic dynamicBlock compress rawEncode finishEncode lookup subEntry build "
             "buildEntry hashBits insertRange longest zlibNew setDict checkHeader zlibDecode zlibFinish "
             "nextAfter gzipDecode gzipFinish gzipEncode gzipFinishEncode probPrices engine literalFull "
             "literalPrice emitLiteral emitMatch shortRep longRep eosMarker repPrice treePrices lenRow distNew "
             "distFill distPrice matchRow repRow greedy optimal parseWindow relax traceBack replay kernel props "
             "resetState initRange finishRange runKernel copyFast copyLinear advance append runWindow "
             "windowClosure runWith contiguous pushMatch sized insert grow findLongest finder skipTo step "
             "walkFast walkTail finishChunk decodeAhead decodeContig chunkNew chunkPush chunkFlush oneChunk "
             "chunkBody trim chunkEncode bcjConvert filterParse filterRun filters filterPush filtered varint "
             "blockHeader footer indexTable dictSize branchFilter drainPending stream stageChunks "
             "compressedChunk rawChunk trailer xzEncode xzFinish xzReset resetClosure resetDict drainFiltered "
             "drainWindow indexTake fillScratch streamHeader parseBlock xzRun xzFinishDecode finishContig "
             "forward rebase fastHash prefixBlock hcInsert hcLongest highBlock optimalBlock emitSeq lastLits "
             "blockAppend blockInto copyWithin load16 lzCopy stripes update digest startNext buildBlock "
             "drainBlock drainStaged lzEncode lzFinish drainDecoded decodePayload directPayload flags lzDecode "
             "finishDecode bwt symbol groups groupPart expand tryHeader blockEnd between readBlock symbols "
             "bzRun bzDrain derandomise bzDecode bzFinish rleOne rleTwo opcode x86 arm thumb arm64 ppc sparc "
             "ia64 riscEncode riscDecode bcjNew hold bcjStep bcjFinish bcjReset delta").split()
    return certify(arch, out, files, "compcoltools", "Compcol", "CompcolConstants", crates, 69, names)
