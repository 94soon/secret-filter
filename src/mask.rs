use crate::{Filter, Found};

impl Filter {
    /// Replaces every found secret in `text`.
    ///
    /// Findings that overlap are replaced together, once. `replacement` then gets
    /// the finding of the most certain [`Class`](crate::Class) among them, with
    /// `start` and `end` widened to the whole replaced range. It does not get the
    /// [`Origin`](crate::Origin) and the [`literals`](crate::Found::literals) of the
    /// others. Findings without a range in the text are skipped.
    ///
    /// `text` has to be the string that [`Filter::find`] searched. With another
    /// one, `mask` replaces the wrong places. To mask bytes, turn them into a
    /// string first and pass that same string to both.
    ///
    /// # Panics
    ///
    /// Panics when a finding is outside of `text` or splits one of its characters.
    /// The message does not quote the text. Not every text that differs from the
    /// searched one leads to a panic.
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
            // Slicing would quote the text in its panic message.
            let fits = text.is_char_boundary(item.start) && text.is_char_boundary(item.end);
            assert!(fits, "a finding does not fit the text");
            out.push_str(&text[copied..item.start]);
            out.push_str(replacement(item).as_ref());
            copied = item.end;
        }
        out.push_str(&text[copied..]);
        out
    }
}
