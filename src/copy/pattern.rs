//! Include and exclude patterns of a copy (`--exclude`, `--parents`): the
//! same moby/patternmatcher engine `.dockerignore` uses, from the context
//! module, with the texts the copier puts in its errors.

pub(crate) use crate::context::MatchInfo;

#[derive(Debug)]
pub(crate) struct PatternMatcher(crate::context::PatternMatcher);

impl PatternMatcher {
    pub(crate) fn new(patterns: &[String]) -> Result<PatternMatcher, String> {
        crate::context::PatternMatcher::new(patterns).map(PatternMatcher).map_err(|e| e.to_string())
    }

    pub(crate) fn exclusions(&self) -> bool {
        self.0.exclusions()
    }

    pub(crate) fn matches_using_parent_results(&self, file: &str, parent: &MatchInfo) -> Result<(bool, MatchInfo), String> {
        self.0.matches_using_parent_results(file.as_bytes(), parent).map_err(|e| e.to_string())
    }
}
