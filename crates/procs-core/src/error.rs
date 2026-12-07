use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum ProcsError {
    Io(String),
    Platform(String),
    InvalidIconKey(String),
}

impl Display for ProcsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(message) => write!(formatter, "I/O error: {message}"),
            Self::Platform(message) => write!(formatter, "platform error: {message}"),
            Self::InvalidIconKey(key) => write!(formatter, "invalid icon key: {key}"),
        }
    }
}

impl std::error::Error for ProcsError {}

impl From<std::io::Error> for ProcsError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ProcsError>;
