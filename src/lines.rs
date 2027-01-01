//! Splits what a program or file gives us into lines, without trusting it to
//! ever end one.

/// Longer lines are skipped. Nothing we look for comes close: nginx's longest
/// possible request, with every byte escaped, is half of this.
pub const MAX_LINE: usize = 256 * 1024;

pub struct Lines {
    line: Vec<u8>,
    max: usize,
    /// Inside a line that is too long.
    skipping: bool,
}

impl Lines {
    pub fn new(max: usize) -> Self {
        Self {
            line: Vec::new(),
            max,
            skipping: false,
        }
    }

    /// Take in the next bytes, and hand over each line they complete.
    pub fn feed(&mut self, bytes: &[u8], mut each: impl FnMut(&[u8])) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            let (text, ended) = match part.strip_suffix(b"\n") {
                Some(text) => (text, true),
                None => (part, false),
            };
            if self.line.len() + text.len() > self.max {
                self.skipping = true;
                self.line = Vec::new();
            }
            if !self.skipping {
                self.line.extend_from_slice(text);
            }
            if ended {
                self.finish(&mut each);
            }
        }
    }

    /// The end: whatever is left is the last line.
    pub fn finish(&mut self, mut each: impl FnMut(&[u8])) {
        if !self.skipping && !self.line.is_empty() {
            each(&self.line);
        }
        self.line.clear();
        self.skipping = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(max: usize, chunks: &[&str]) -> Vec<String> {
        let mut found = Vec::new();
        let mut lines = Lines::new(max);
        let mut each = |line: &[u8]| found.push(String::from_utf8_lossy(line).into_owned());
        for chunk in chunks {
            lines.feed(chunk.as_bytes(), &mut each);
        }
        lines.finish(&mut each);
        found
    }

    #[test]
    fn lines_can_arrive_in_pieces() {
        assert_eq!(
            lines(9, &["one\ntw", "o\n\nth", "ree"]),
            ["one", "two", "three"]
        );
    }

    #[test]
    fn a_line_that_is_too_long_is_skipped_whole() {
        // Not cut short: a cut line could read as something else.
        assert_eq!(
            lines(4, &["12345\nok\n123", "45", "6789\nfine\nlonger"]),
            ["ok", "fine"]
        );
    }
}
