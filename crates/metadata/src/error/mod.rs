use model::Error;

pub(crate) fn backend(error: Error) -> Error {
    error
}

pub(crate) fn unknown_commit(error: Error) -> Error {
    error
}

pub(crate) fn corrupt(message: &str) -> Error {
    Error::Corruption(message.to_owned())
}

pub(crate) fn conflict(message: &str) -> Error {
    Error::Conflict(message.to_owned())
}
