mod cases;
mod connection;
mod dump_completion;
mod normalization;
mod support;

use super as discover;
use support::{TestResult, assert_invalid, assert_limit, band, msg, normalize_messages};
