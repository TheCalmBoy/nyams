#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
        }
    }
    /// FAIL/WARN first within a section.
    pub fn rank(self) -> u8 {
        match self {
            Status::Fail => 0,
            Status::Warn => 1,
            Status::Pass => 2,
            Status::Skip => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Host = 0,
    Config = 1,
    Containers = 2,
    Api = 3,
    Wiring = 4,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Section::Host => "host",
            Section::Config => "config",
            Section::Containers => "containers",
            Section::Api => "service APIs",
            Section::Wiring => "wiring",
        }
    }
}

/// One doctor row. FAIL/WARN rows must carry a fix (design principle 1);
/// constructors enforce it by signature.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: String,
    pub section: Section,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
}

impl Outcome {
    pub fn pass(id: impl Into<String>, section: Section, detail: impl Into<String>) -> Self {
        Self { id: id.into(), section, status: Status::Pass, detail: detail.into(), fix: None }
    }
    pub fn warn(
        id: impl Into<String>,
        section: Section,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            section,
            status: Status::Warn,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
    pub fn fail(
        id: impl Into<String>,
        section: Section,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            section,
            status: Status::Fail,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
    pub fn skip(id: impl Into<String>, section: Section, detail: impl Into<String>) -> Self {
        Self { id: id.into(), section, status: Status::Skip, detail: detail.into(), fix: None }
    }
}
