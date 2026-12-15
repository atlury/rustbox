#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NeedsInput,
    NeedsOutput,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub consumed: usize,
    pub produced: usize,
    pub status: Status,
}
