/* The freestanding release aborts on panic and has no stack unwinder. */
SECTIONS {
  /DISCARD/ : { *(.eh_frame .eh_frame.* .eh_frame_hdr) }
} INSERT AFTER .text;
