use crate::{Filter, Found};

impl Filter {
    /// Replaces every found secret in `text`.
    ///
    /// Findings that overlap are replaced together, once. `replacement` then gets
    /// the finding of the most certain [`Class`](crate::Class) among them, with
    /// `start` and `end` widened to the whole replaced range. Findings without a
    /// range in the text are skipped.
    ///
    /// # Panics
    ///
    /// Panics when a finding does not lie on character boundaries of `text`,
    /// which happens when `found` belongs to another text.
    pub fn mask<R: AsRef<str>>(
        &self,
        text: &str,
        found: &[Found],
        mut replacement: impl FnMut(&Found) -> R,
    ) -> String {
        let mut order: Vec<&Found> = found.iter().filter(|item| item.start < item.end).collect();
        order.sort_by_key(|item| (item.start, item.class));

        let mut merged: Vec<Found> = Vec::new();
        for item in order {
            match merged.last_mut() {
                Some(last) if item.start < last.end => {
                    let (start, end) = (last.start, last.end.max(item.end));
                    if item.class < last.class {
                        *last = Found { line: last.line, ..item.clone() };
                    }
                    (last.start, last.end) = (start, end);
                }
                _ => merged.push(item.clone()),
            }
        }

        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        for item in &merged {
            out.push_str(&text[copied..item.start]);
            out.push_str(replacement(item).as_ref());
            copied = item.end;
        }
        out.push_str(&text[copied..]);
        out
    }
}
