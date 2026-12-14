#![allow(
    clippy::match_same_arms,
    clippy::single_match_else,
    clippy::single_match,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::indexing_slicing,
    clippy::large_stack_arrays,
    clippy::cast_possible_truncation,
    clippy::unnecessary_cast,
    clippy::wildcard_enum_match_arm,
    clippy::needless_return,
    dead_code
)]

pub mod dynamic;
pub mod form;
pub mod identify;
pub mod ild;
pub mod operand;
pub mod register;
pub mod state;
