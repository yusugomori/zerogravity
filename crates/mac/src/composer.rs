use crate::bridge::PendingPrompt;
use crate::tui::{literal, paint, rule_color, BLUE, CYAN, DIM, YELLOW};
use crossterm::terminal::{self, ClearType};
use crossterm::{cursor, queue};
use std::io::{self, Write};
use unicode_width::UnicodeWidthStr;
use zgy_protocol::APP_TITLE;

const PLACEHOLDER_FULL: &str = "Queue note for next tool call";
const PLACEHOLDER_SHORT: &str = "Queue note…";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptMode {
    Auto,
    Manual,
    Probe,
}

pub struct ComposerView<'a> {
    pub cols: usize,
    pub rows: usize,
    pub buf: &'a [char],
    pub cursor_idx: usize,
    pub active_pending: Option<&'a PendingPrompt>,
    pub mode: PromptMode,
    pub queued_count: usize,
    pub show_shortcuts: bool,
    pub color: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerFrame {
    pub lines: Vec<String>,
    pub line_widths: Vec<usize>,
    pub cursor_row: usize,
    pub cursor_col: usize,
}

fn take_prefix_width(s: &str, max_w: usize) -> (String, usize) {
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = UnicodeWidthStr::width(ch.encode_utf8(&mut [0; 4]));
        if w + cw > max_w {
            break;
        }
        out.push(ch);
        w += cw;
    }
    (out, w)
}

fn take_suffix_width(s: &str, max_w: usize) -> (String, usize) {
    let mut rev_chars = Vec::new();
    let mut w = 0usize;
    for ch in s.chars().rev() {
        let cw = UnicodeWidthStr::width(ch.encode_utf8(&mut [0; 4]));
        if w + cw > max_w {
            break;
        }
        rev_chars.push(ch);
        w += cw;
    }
    while rev_chars
        .last()
        .is_some_and(|ch| UnicodeWidthStr::width(ch.encode_utf8(&mut [0; 4])) == 0)
    {
        rev_chars.pop();
    }
    rev_chars.reverse();
    (rev_chars.into_iter().collect(), w)
}

fn left_hint_tiers(view: &ComposerView<'_>) -> [String; 3] {
    match view.active_pending {
        Some(p) if p.job_name == "ask_mac" => [
            "Enter reply · empty Enter done · /quit exit".into(),
            "Enter reply · /done · /quit".into(),
            "Enter / /done".into(),
        ],
        Some(_) => [
            "y approve · y <note> · n <feedback> · q quit".into(),
            "y ok · n feedback · q quit".into(),
            "y / n / q".into(),
        ],
        None if view.queued_count > 0 => {
            let n = view.queued_count;
            [
                format!("{n} queued for next tool · /drop clear · ? shortcuts"),
                format!("{n} queued · /drop · ? help"),
                format!("{n}q · ?"),
            ]
        }
        None => ["? for shortcuts".into(), "? shortcuts".into(), "?".into()],
    }
}

fn select_left_hint(view: &ComposerView<'_>, max_w: usize) -> (String, usize) {
    let tiers = left_hint_tiers(view);
    for cand in &tiers {
        let w = UnicodeWidthStr::width(cand.as_str());
        if w <= max_w {
            return (cand.clone(), w);
        }
    }
    take_prefix_width(&tiers[2], max_w)
}

pub fn render_composer_frame(view: &ComposerView<'_>) -> ComposerFrame {
    let cols = view.cols.max(1);
    let rows = view.rows;
    let color = view.color;
    let (prefix_plain, prefix_colored) = match view.active_pending {
        Some(p) if p.job_name == "ask_mac" && cols >= 14 => (
            "reply > ",
            format!(
                "{} {} ",
                paint("reply", CYAN, color),
                paint(">", BLUE, color)
            ),
        ),
        Some(_) if cols >= 24 => (
            "approve [y/n/q] > ",
            format!(
                "{} {} ",
                paint("approve [y/n/q]", YELLOW, color),
                paint(">", BLUE, color)
            ),
        ),
        _ => ("> ", format!("{} ", paint(">", BLUE, color))),
    };
    let prefix_w = UnicodeWidthStr::width(prefix_plain);
    let avail = cols.saturating_sub(prefix_w + 1);

    let (input_line, input_w, cursor_col) = if prefix_w >= cols {
        let (p_trunc, pw) = take_prefix_width(prefix_plain, cols.saturating_sub(1));
        (
            paint(&p_trunc, BLUE, color),
            pw,
            pw.min(cols.saturating_sub(1)),
        )
    } else if view.buf.is_empty() && view.active_pending.is_none() {
        let ph_full_w = UnicodeWidthStr::width(PLACEHOLDER_FULL);
        let ph_short_w = UnicodeWidthStr::width(PLACEHOLDER_SHORT);
        let (ph_str, ph_w) = if avail >= ph_full_w {
            (paint(PLACEHOLDER_FULL, DIM, color), ph_full_w)
        } else if avail >= ph_short_w {
            (paint(PLACEHOLDER_SHORT, DIM, color), ph_short_w)
        } else {
            (String::new(), 0)
        };
        (
            format!("{prefix_colored}{ph_str}"),
            prefix_w + ph_w,
            prefix_w.min(cols.saturating_sub(1)),
        )
    } else {
        let idx = view.cursor_idx.min(view.buf.len());
        let before_raw: String = view.buf[..idx].iter().collect();
        let after_raw: String = view.buf[idx..].iter().collect();
        let before = literal(&before_raw);
        let after = literal(&after_raw);
        let before_w = UnicodeWidthStr::width(before.as_str());
        let after_w = UnicodeWidthStr::width(after.as_str());

        let (shown, cur_off, shown_w) = if avail == 0 {
            (String::new(), 0, 0)
        } else if before_w + after_w <= avail {
            (format!("{before}{after}"), before_w, before_w + after_w)
        } else if avail == 1 {
            ("…".to_owned(), 0, 1)
        } else {
            let (tail_before, wb) = take_suffix_width(&before, avail - 1);
            let cur = 1 + wb;
            let (head_after, wa) = take_prefix_width(&after, avail.saturating_sub(cur));
            (format!("…{tail_before}{head_after}"), cur, cur + wa)
        };
        (
            format!("{prefix_colored}{shown}"),
            prefix_w + shown_w,
            (prefix_w + cur_off).min(cols.saturating_sub(1)),
        )
    };

    if rows < 5 {
        return ComposerFrame {
            lines: vec![input_line],
            line_widths: vec![input_w],
            cursor_row: 0,
            cursor_col,
        };
    }

    let rule_plain = "─".repeat(cols);
    let rule_line = paint(&rule_plain, rule_color(), color);

    let (mode_word, mode_color) = match view.mode {
        PromptMode::Auto => ("auto", YELLOW),
        PromptMode::Manual => ("manual", CYAN),
        PromptMode::Probe => ("probe", YELLOW),
    };
    let suffix_plain = format!(" · {APP_TITLE}");
    let right_plain = format!("{mode_word}{suffix_plain}");
    let right_w = UnicodeWidthStr::width(right_plain.as_str());
    let right_colored = format!(
        "{}{}",
        paint(mode_word, mode_color, color),
        paint(&suffix_plain, DIM, color)
    );

    let (footer_line, footer_w) = if right_w + 3 <= cols {
        let max_left = cols - right_w - 2;
        let (left_str, lw) = select_left_hint(view, max_left);
        let gap = " ".repeat(cols - lw - right_w);
        (
            format!("{}{gap}{right_colored}", paint(&left_str, DIM, color)),
            cols,
        )
    } else if right_w <= cols {
        let gap = " ".repeat(cols - right_w);
        (format!("{gap}{right_colored}"), cols)
    } else {
        let (r_trunc, rw) = take_prefix_width(&right_plain, cols);
        (paint(&r_trunc, DIM, color), rw)
    };

    let mut lines = vec![
        String::new(),
        rule_line.clone(),
        input_line,
        rule_line,
        footer_line,
    ];
    let mut line_widths = vec![0, cols, input_w, cols, footer_w];

    if view.show_shortcuts && view.active_pending.is_none() && rows >= 7 {
        for sc in [
            "  Enter queue note · /drop clear queue · Ctrl-C / Ctrl-D exit · Esc close",
            "  Ctrl-A/E start/end · Ctrl-U clear to start · Ctrl-W delete word",
        ] {
            let (sc_trunc, sw) = take_prefix_width(sc, cols);
            lines.push(paint(&sc_trunc, DIM, color));
            line_widths.push(sw);
        }
    }

    ComposerFrame {
        lines,
        line_widths,
        cursor_row: 2,
        cursor_col,
    }
}

#[derive(Default)]
pub(crate) struct ComposerRenderer {
    drawn: bool,
    last_cols: u16,
    last_line_widths: Vec<usize>,
    last_cursor_row: usize,
    last_cursor_col: usize,
}

impl ComposerRenderer {
    fn rows_above_cursor(&self, current_cols: u16) -> usize {
        if !self.drawn {
            return 0;
        }
        if current_cols == 0 || self.last_cols == 0 || current_cols >= self.last_cols {
            return self.last_cursor_row;
        }
        let c = current_cols as usize;
        let mut up = 0usize;
        for &w in self.last_line_widths.iter().take(self.last_cursor_row) {
            up += if w == 0 { 1 } else { w.div_ceil(c) };
        }
        up + (self.last_cursor_col / c)
    }

    pub(crate) fn clear(&mut self, stdout: &mut io::Stdout, current_cols: u16) -> io::Result<()> {
        if !self.drawn {
            return Ok(());
        }
        let up = self.rows_above_cursor(current_cols);
        let mut out = Vec::with_capacity(64);
        if up > 0 {
            queue!(out, cursor::MoveUp(up as u16))?;
        }
        queue!(
            out,
            cursor::MoveToColumn(0),
            terminal::Clear(ClearType::FromCursorDown)
        )?;
        stdout.write_all(&out)?;
        stdout.flush()?;
        self.drawn = false;
        self.last_line_widths.clear();
        self.last_cursor_row = 0;
        self.last_cursor_col = 0;
        Ok(())
    }

    pub(crate) fn redraw(
        &mut self,
        stdout: &mut io::Stdout,
        frame: &ComposerFrame,
        cols: u16,
    ) -> io::Result<()> {
        let n = frame.lines.len();
        if n == 0 {
            return Ok(());
        }
        let mut out = Vec::with_capacity(512);
        let in_place = self.drawn && cols == self.last_cols && n == self.last_line_widths.len();

        if in_place {
            if self.last_cursor_row > 0 {
                queue!(out, cursor::MoveUp(self.last_cursor_row as u16))?;
            }
        } else {
            if self.drawn {
                let up = self.rows_above_cursor(cols);
                if up > 0 {
                    queue!(out, cursor::MoveUp(up as u16))?;
                }
            }
            queue!(
                out,
                cursor::MoveToColumn(0),
                terminal::Clear(ClearType::FromCursorDown)
            )?;
            for _ in 1..n {
                out.extend_from_slice(b"\r\n");
            }
            if n > 1 {
                queue!(out, cursor::MoveUp((n - 1) as u16))?;
            }
        }

        for i in 0..n {
            queue!(out, cursor::MoveToColumn(0))?;
            out.extend_from_slice(frame.lines[i].as_bytes());
            if frame.line_widths[i] < cols as usize {
                queue!(out, terminal::Clear(ClearType::UntilNewLine))?;
            }
            if i + 1 < n {
                queue!(out, cursor::MoveDown(1))?;
            }
        }

        let up_to_input = (n - 1).saturating_sub(frame.cursor_row);
        if up_to_input > 0 {
            queue!(out, cursor::MoveUp(up_to_input as u16))?;
        }
        queue!(out, cursor::MoveToColumn(frame.cursor_col as u16))?;

        stdout.write_all(&out)?;
        stdout.flush()?;

        self.drawn = true;
        self.last_cols = cols;
        self.last_line_widths.clone_from(&frame.line_widths);
        self.last_cursor_row = frame.cursor_row;
        self.last_cursor_col = frame.cursor_col;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::{RESET, RULE_COLOR, RULE_COLOR_256};

    #[test]
    fn renders_bordered_composer_placeholder_and_responsive_queue_footer() {
        let frame = render_composer_frame(&ComposerView {
            cols: 80,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(frame.lines.len(), 5);
        assert_eq!(frame.lines[0], "");
        assert_eq!(frame.lines[1], "─".repeat(80));
        assert_eq!(frame.lines[2], "> Queue note for next tool call");
        assert_eq!(frame.lines[3], "─".repeat(80));
        assert!(frame.lines[4].starts_with("? for shortcuts"));
        assert!(frame.lines[4].ends_with(&format!("auto · {APP_TITLE}")));
        assert_eq!(UnicodeWidthStr::width(frame.lines[4].as_str()), 80);
        assert_eq!(frame.cursor_row, 2);
        assert_eq!(frame.cursor_col, 2);

        let queued_wide = render_composer_frame(&ComposerView {
            cols: 90,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 2,
            show_shortcuts: false,
            color: false,
        });
        assert!(
            queued_wide.lines[4].starts_with("2 queued for next tool · /drop clear · ? shortcuts")
        );

        let queued_med = render_composer_frame(&ComposerView {
            cols: 54,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 2,
            show_shortcuts: false,
            color: false,
        });
        assert!(queued_med.lines[4].starts_with("2 queued · /drop · ? help"));

        let queued_narrow = render_composer_frame(&ComposerView {
            cols: 34,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 2,
            show_shortcuts: false,
            color: false,
        });
        assert!(queued_narrow.lines[4].starts_with("2q · ?"));

        let colored = render_composer_frame(&ComposerView {
            cols: 60,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: true,
        });
        assert!(
            colored.lines[1].starts_with(RULE_COLOR)
                || colored.lines[1].starts_with(RULE_COLOR_256)
        );
        assert!(colored.lines[2].contains(&format!("{BLUE}>{RESET}")));
        assert!(colored.lines[4].contains(&format!("{YELLOW}auto{RESET}")));
    }

    #[test]
    fn handles_unicode_byte_and_display_width_classes_and_nfd_truncation() {
        let mixed_str = "A caféÜ cafe\u{0301} 日本語한글 🚀🦀";
        let mixed: Vec<char> = mixed_str.chars().collect();
        assert_eq!(mixed.len(), 22);

        let after_nfd_idx = "A caféÜ cafe\u{0301}".chars().count();
        assert_eq!(after_nfd_idx, 13);
        let frame_nfd = render_composer_frame(&ComposerView {
            cols: 80,
            rows: 24,
            buf: &mixed,
            cursor_idx: after_nfd_idx,
            active_pending: None,
            mode: PromptMode::Manual,
            queued_count: 0,
            show_shortcuts: true,
            color: false,
        });
        assert_eq!(frame_nfd.lines.len(), 7);
        assert_eq!(frame_nfd.lines[2], format!("> {mixed_str}"));
        assert_eq!(frame_nfd.cursor_row, 2);
        assert_eq!(frame_nfd.cursor_col, 2 + 12);
        assert!(frame_nfd.lines[4].ends_with(&format!("manual · {APP_TITLE}")));
        assert!(frame_nfd.lines[5].contains("Enter queue note · /drop clear queue"));

        let frame_end = render_composer_frame(&ComposerView {
            cols: 80,
            rows: 24,
            buf: &mixed,
            cursor_idx: mixed.len(),
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(frame_end.cursor_col, 2 + 28);

        let nfd_tail: Vec<char> = "cafe\u{0301}\u{2764}\u{fe0f}한글🚀🦀".chars().collect();
        let narrow = render_composer_frame(&ComposerView {
            cols: 12,
            rows: 24,
            buf: &nfd_tail,
            cursor_idx: nfd_tail.len(),
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(narrow.lines[2], "> …한글🚀🦀");
        assert!(!narrow.lines[2].starts_with("> …\u{0301}"));
        assert!(!narrow.lines[2].starts_with("> …\u{fe0f}"));
        assert!(narrow.line_widths[2] < 12);
        assert_eq!(narrow.cursor_col, 2 + 1 + 8);

        let exact_combine_boundary: Vec<char> = "cafe\u{0301}XYZ".chars().collect();
        let boundary_frame = render_composer_frame(&ComposerView {
            cols: 7,
            rows: 24,
            buf: &exact_combine_boundary,
            cursor_idx: exact_combine_boundary.len(),
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(boundary_frame.lines[2], "> …XYZ");
        assert!(!boundary_frame.lines[2].contains('\u{0301}'));
        assert_eq!(boundary_frame.cursor_col, 6);
    }

    #[test]
    fn renders_pending_approval_and_ask_mac_prompts_and_reflow_math() {
        let approve = PendingPrompt {
            id: "op1".into(),
            job_name: "propose_command".into(),
            summary: "Host command\ncargo test".into(),
            ask_message: None,
            worker: Some("w1".into()),
        };
        let f_app = render_composer_frame(&ComposerView {
            cols: 80,
            rows: 24,
            buf: &['y'],
            cursor_idx: 1,
            active_pending: Some(&approve),
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(f_app.lines[2], "approve [y/n/q] > y");
        assert_eq!(f_app.cursor_col, 19);
        assert!(f_app.lines[4].starts_with("y approve"));

        let ask = PendingPrompt {
            id: "op2".into(),
            job_name: "ask_mac".into(),
            summary: "ask".into(),
            ask_message: Some("msg".into()),
            worker: None,
        };
        let f_ask = render_composer_frame(&ComposerView {
            cols: 80,
            rows: 24,
            buf: &[],
            cursor_idx: 0,
            active_pending: Some(&ask),
            mode: PromptMode::Probe,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(f_ask.lines[2], "reply > ");
        assert_eq!(f_ask.cursor_col, 8);
        assert!(f_ask.lines[4].ends_with(&format!("probe · {APP_TITLE}")));

        let compact = render_composer_frame(&ComposerView {
            cols: 40,
            rows: 4,
            buf: &['a'],
            cursor_idx: 1,
            active_pending: None,
            mode: PromptMode::Auto,
            queued_count: 0,
            show_shortcuts: false,
            color: false,
        });
        assert_eq!(compact.lines.len(), 1);
        assert_eq!(compact.cursor_row, 0);
        assert_eq!(compact.cursor_col, 3);

        let renderer = ComposerRenderer {
            drawn: true,
            last_cols: 100,
            last_line_widths: vec![0, 100, 10, 100, 100],
            last_cursor_row: 2,
            last_cursor_col: 10,
        };
        assert_eq!(renderer.rows_above_cursor(100), 2);
        assert_eq!(renderer.rows_above_cursor(60), 3);
    }
}
