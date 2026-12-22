// Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Third-party attribution: the parser is ported from Go's `regexp/syntax`
// (`parse.go`, `regexp.go`, `perl_groups.go`), Copyright 2009, 2011 The Go
// Authors, BSD-3-Clause licensed. See https://go.dev/LICENSE.

//! go's `regexp` for the `dedup` expression of a `DNSBootstrapID`.
//!
//! [`GoRegexp::compile`] accepts and refuses what go's `regexp.Compile` does,
//! in the same words: the parser is go's, with its limits on nesting and size,
//! which depend on how it counts and reuses its nodes. The tree it builds is
//! then written in the syntax of the `regex` crate, whose matching rules
//! (leftmost, first alternative) are go's.
//!
//! The expressions are matched against host names, which are ASCII: a DNS
//! library writes any other byte as `\DDD`. So a Unicode class (`\p{Greek}`)
//! is only known by its name and its ASCII members, and case folding only by
//! the letters that fold to an ASCII one. For the same reason go's third limit,
//! 32 million characters in all classes together (26,000 times `\pL`), is not
//! kept.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::OnceLock;

use algo_types::raw_text::go_lossy;
use regex::{Regex, RegexBuilder};

/// A compiled expression.
#[derive(Debug, Clone)]
pub struct GoRegexp {
    source: String,
    regex: Regex,
}

impl GoRegexp {
    /// go `regexp.Compile`; the error is the text of go's.
    ///
    /// go accepts 1,000 levels of nesting, on stacks that grow. The recursions
    /// here and in `regex` need more than a thread has by default.
    pub fn compile(expr: &[u8]) -> Result<Self, String> {
        const STACK: usize = 64 << 20;
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(scope, || Self::compile_here(expr))
                .map_err(|e| e.to_string())?
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    fn compile_here(expr: &[u8]) -> Result<Self, String> {
        let mut parser = Parser::new(expr);
        let root = parser.parse().map_err(|stop| {
            let (code, at) = match stop {
                Stop::Error(code, at) => (code, at),
                Stop::Limit(code) => (code, expr.to_vec()),
            };
            format!("error parsing regexp: {code}: `{}`", go_lossy(&at))
        })?;
        let mut pattern = String::new();
        parser.write(root, &mut pattern);
        let regex = RegexBuilder::new(&pattern)
            .size_limit(usize::MAX)
            .nest_limit(u32::MAX)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            source: go_lossy(expr),
            regex,
        })
    }

    /// go `Regexp.String`.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// go `Regexp.ReplaceAllString(text, "")`.
    pub fn remove_all(&self, text: &str) -> String {
        self.regex.replace_all(text, "").into_owned()
    }
}

const MAX_HEIGHT: usize = 1000;
/// go `maxSize`: 128 MB of 40-byte instructions.
const MAX_SIZE: i64 = (128 << 20) / 40;
const MAX_RUNE: i32 = 0x10FFFF;
const MIN_FOLD: i32 = 0x41;
const MAX_FOLD: i32 = 0x1e943;

const LARGE: &str = "expression too large";
const NESTING: &str = "expression nests too deeply";
const CHAR_RANGE: &str = "invalid character class range";
const ESCAPE: &str = "invalid escape sequence";
const NAMED_CAPTURE: &str = "invalid named capture";
const PERL_OP: &str = "invalid or unsupported Perl syntax";
const REPEAT_OP: &str = "invalid nested repetition operator";
const REPEAT_SIZE: &str = "invalid repeat count";
const UTF8: &str = "invalid UTF-8";
const MISSING_BRACKET: &str = "missing closing ]";
const MISSING_PAREN: &str = "missing closing )";
const MISSING_ARGUMENT: &str = "missing argument to repetition operator";
const TRAILING_BACKSLASH: &str = "trailing backslash at end of expression";
const UNEXPECTED_PAREN: &str = "unexpected )";

/// Why parsing stops.
#[derive(Debug)]
enum Stop {
    /// go `*Error`: what is wrong, and the part of the expression.
    Error(&'static str, Vec<u8>),
    /// go panics with the code, and reports the whole expression.
    Limit(&'static str),
}

fn error<T>(code: &'static str, at: &[u8]) -> Result<T, Stop> {
    Err(Stop::Error(code, at.to_vec()))
}

type Flags = u16;
// go's other flags are always on in the mode of `regexp.Compile`
const FOLD_CASE: Flags = 1;
const DOT_NL: Flags = 1 << 1;
const ONE_LINE: Flags = 1 << 2;
const NON_GREEDY: Flags = 1 << 3;
const WAS_DOLLAR: Flags = 1 << 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Op {
    EmptyMatch,
    Literal,
    CharClass,
    AnyCharNotNl,
    AnyChar,
    BeginLine,
    EndLine,
    BeginText,
    EndText,
    WordBoundary,
    NoWordBoundary,
    Capture,
    Star,
    Plus,
    Quest,
    Repeat,
    Concat,
    Alternate,
    // go `opPseudo` and above: only on the parse stack
    LeftParen,
    VerticalBar,
}

impl Op {
    fn is_pseudo(self) -> bool {
        self >= Op::LeftParen
    }
}

/// Index of a node in [`Parser::nodes`].
type Id = usize;

/// go `Regexp`.
#[derive(Debug, Clone)]
struct Node {
    op: Op,
    flags: Flags,
    sub: Vec<Id>,
    /// The characters of a literal, the ranges (pairs) of a class.
    rune: Vec<i32>,
    min: i32,
    max: i32,
    /// Number of the group, 0 if it does not capture.
    cap: i32,
}

struct Parser<'a> {
    whole: &'a [u8],
    flags: Flags,
    nodes: Vec<Node>,
    /// go `free`: nodes to be used again, the last one first. They do not count
    /// towards go's `numRegexp`, which is `nodes.len()`.
    free: Vec<Id>,
    stack: Vec<Id>,
    num_cap: i32,
    repeats: i64,
    /// Kept only once the expression is large enough to come near a limit.
    height: Option<HashMap<Id, usize>>,
    size: Option<HashMap<Id, i64>>,
}

impl<'a> Parser<'a> {
    fn new(whole: &'a [u8]) -> Self {
        Self {
            whole,
            flags: ONE_LINE,
            nodes: Vec::new(),
            free: Vec::new(),
            stack: Vec::new(),
            num_cap: 0,
            repeats: 1,
            height: None,
            size: None,
        }
    }

    fn new_node(&mut self, op: Op) -> Id {
        let node = Node {
            op,
            flags: 0,
            sub: Vec::new(),
            rune: Vec::new(),
            min: 0,
            max: 0,
            cap: 0,
        };
        if let Some(id) = self.free.pop() {
            self.nodes[id] = node;
            return id;
        }
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    fn reuse(&mut self, id: Id) {
        if let Some(height) = &mut self.height {
            height.remove(&id);
        }
        self.free.push(id);
    }

    fn op_of(&self, id: Id) -> Op {
        self.nodes[id].op
    }

    // ---- limits ----

    fn check_limits(&mut self, id: Id) -> Result<(), Stop> {
        self.check_size(id)?;
        self.check_height(id)
    }

    fn check_size(&mut self, id: Id) -> Result<(), Stop> {
        if self.size.is_none() {
            let node = &self.nodes[id];
            if node.op == Op::Repeat {
                let n = if node.max == -1 { node.min } else { node.max };
                let n = i64::from(n.max(1));
                if n > MAX_SIZE / self.repeats {
                    self.repeats = MAX_SIZE;
                } else {
                    self.repeats *= n;
                }
            }
            if (self.nodes.len() as i64) < MAX_SIZE / self.repeats {
                return Ok(());
            }
            self.size = Some(HashMap::new());
            for i in 0..self.stack.len() {
                self.check_size(self.stack[i])?;
            }
        }
        if self.calc_size(id, true) > MAX_SIZE {
            return Err(Stop::Limit(LARGE));
        }
        Ok(())
    }

    fn calc_size(&mut self, id: Id, force: bool) -> i64 {
        if !force {
            if let Some(size) = self.size.as_ref().and_then(|s| s.get(&id)) {
                return *size;
            }
        }
        let subs = self.nodes[id].sub.clone();
        let sub: i64 = subs.iter().map(|&s| self.calc_size(s, false)).sum();
        let node = &self.nodes[id];
        let (min, max) = (i64::from(node.min), i64::from(node.max));
        let size = match node.op {
            Op::Literal => node.rune.len() as i64,
            Op::Capture | Op::Star => 2 + sub,
            Op::Plus | Op::Quest => 1 + sub,
            Op::Concat => sub,
            Op::Alternate => sub + (subs.len() as i64 - 1).max(0),
            Op::Repeat if max == -1 && min == 0 => 2 + sub,
            Op::Repeat if max == -1 => 1 + min * sub,
            Op::Repeat => max * sub + (max - min),
            _ => 0,
        };
        let size = size.max(1);
        self.size.get_or_insert_default().insert(id, size);
        size
    }

    fn check_height(&mut self, id: Id) -> Result<(), Stop> {
        if self.nodes.len() < MAX_HEIGHT {
            return Ok(());
        }
        if self.height.is_none() {
            self.height = Some(HashMap::new());
            for i in 0..self.stack.len() {
                self.check_height(self.stack[i])?;
            }
        }
        if self.calc_height(id, true) > MAX_HEIGHT {
            return Err(Stop::Limit(NESTING));
        }
        Ok(())
    }

    fn calc_height(&mut self, id: Id, force: bool) -> usize {
        if !force {
            if let Some(height) = self.height.as_ref().and_then(|h| h.get(&id)) {
                return *height;
            }
        }
        let subs = self.nodes[id].sub.clone();
        let below = subs.iter().map(|&s| self.calc_height(s, false)).max();
        let height = 1 + below.unwrap_or(0);
        self.height.get_or_insert_default().insert(id, height);
        height
    }

    // ---- the parse stack ----

    fn push(&mut self, id: Id) -> Result<(), Stop> {
        let node = &self.nodes[id];
        let rune = &node.rune;
        let single = node.op == Op::CharClass && rune.len() == 2 && rune[0] == rune[1];
        // a character in both cases, such as [Aa]
        let folded = node.op == Op::CharClass
            && match rune[..] {
                [a, b, c, d] => a == b && c == d && simple_fold(a) == c && simple_fold(c) == a,
                _ => false,
            };
        if single || folded {
            let flags = if single {
                self.flags & !FOLD_CASE
            } else {
                self.flags | FOLD_CASE
            };
            let first = rune[0];
            if self.maybe_concat(Some((first, flags))) {
                return Ok(());
            }
            let node = &mut self.nodes[id];
            node.op = Op::Literal;
            node.rune.truncate(1);
            node.flags = flags;
        } else {
            self.maybe_concat(None);
        }
        self.stack.push(id);
        self.check_limits(id)
    }

    /// Joins the two literals on top of the stack. `next` then takes the place
    /// of the upper one; reports whether it did.
    fn maybe_concat(&mut self, next: Option<(i32, Flags)>) -> bool {
        let [.., below, top] = self.stack[..] else {
            return false;
        };
        let (a, b) = (&self.nodes[top], &self.nodes[below]);
        if a.op != Op::Literal || b.op != Op::Literal || a.flags & FOLD_CASE != b.flags & FOLD_CASE
        {
            return false;
        }
        let joined = std::mem::take(&mut self.nodes[top].rune);
        self.nodes[below].rune.extend(joined);
        if let Some((rune, flags)) = next {
            self.nodes[top].rune = vec![rune];
            self.nodes[top].flags = flags;
            return true;
        }
        self.stack.pop();
        self.reuse(top);
        false
    }

    fn literal(&mut self, rune: i32) -> Result<(), Stop> {
        let id = self.new_node(Op::Literal);
        let fold = self.flags & FOLD_CASE != 0;
        self.nodes[id].flags = self.flags;
        self.nodes[id].rune = vec![if fold { min_fold_rune(rune) } else { rune }];
        self.push(id)
    }

    fn op(&mut self, op: Op) -> Result<(), Stop> {
        let id = self.new_node(op);
        self.nodes[id].flags = self.flags;
        self.push(id)
    }

    /// Repeats the top of the stack. `before` starts at the operator, `after`
    /// follows it; the result is what follows a `?`.
    fn repeat<'t>(
        &mut self,
        op: Op,
        (min, max): (i32, i32),
        before: &'t [u8],
        mut after: &'t [u8],
        last_repeat: Option<&'t [u8]>,
    ) -> Result<&'t [u8], Stop> {
        let mut flags = self.flags;
        if let Some(rest) = after.strip_prefix(b"?") {
            after = rest;
            flags ^= NON_GREEDY;
        }
        if let Some(last) = last_repeat {
            return error(REPEAT_OP, &last[..last.len() - after.len()]);
        }
        let text = &before[..before.len() - after.len()];
        let sub = match self.stack.last() {
            Some(&top) if !self.op_of(top).is_pseudo() => top,
            _ => return error(MISSING_ARGUMENT, text),
        };
        let id = self.new_node(op);
        let node = &mut self.nodes[id];
        (node.min, node.max, node.flags) = (min, max, flags);
        node.sub = vec![sub];
        *self.stack.last_mut().expect("the repeated node") = id;
        self.check_limits(id)?;
        if op == Op::Repeat && (min >= 2 || max >= 2) && !self.repeat_is_valid(id, 1000) {
            return error(REPEAT_SIZE, text);
        }
        Ok(after)
    }

    /// Whether the repetitions in `id` make at most `n` copies of anything.
    fn repeat_is_valid(&self, id: Id, mut n: i32) -> bool {
        let node = &self.nodes[id];
        if node.op == Op::Repeat {
            let m = match node.max {
                0 => return true,
                -1 => node.min,
                max => max,
            };
            if m > n {
                return false;
            }
            if m > 0 {
                n /= m;
            }
        }
        node.sub.iter().all(|&s| self.repeat_is_valid(s, n))
    }

    /// The nodes above the topmost `|` or `(`, taken off the stack.
    fn take_top(&mut self) -> Vec<Id> {
        let is_pseudo = |id: &Id| self.op_of(*id).is_pseudo();
        let from = self.stack.iter().rposition(is_pseudo).map_or(0, |i| i + 1);
        self.stack.split_off(from)
    }

    fn concat(&mut self) -> Result<(), Stop> {
        self.maybe_concat(None);
        let subs = self.take_top();
        let id = if subs.is_empty() {
            self.new_node(Op::EmptyMatch)
        } else {
            self.collapse(subs, Op::Concat)?
        };
        self.push(id)
    }

    fn alternate(&mut self) -> Result<(), Stop> {
        let subs = self.take_top();
        if let Some(&last) = subs.last() {
            self.clean_alt(last);
        }
        let id = self.collapse(subs, Op::Alternate)?;
        self.push(id)
    }

    fn clean_alt(&mut self, id: Id) {
        let node = &mut self.nodes[id];
        if node.op != Op::CharClass {
            return;
        }
        clean_class(&mut node.rune);
        node.op = match node.rune[..] {
            [0, MAX_RUNE] => Op::AnyChar,
            [0, 9, 11, MAX_RUNE] => Op::AnyCharNotNl,
            _ => return,
        };
        node.rune.clear();
    }

    /// `op` applied to `subs`, whose own `op` nodes are dissolved.
    fn collapse(&mut self, subs: Vec<Id>, op: Op) -> Result<Id, Stop> {
        if let [only] = subs[..] {
            return Ok(only);
        }
        let id = self.new_node(op);
        let mut all = Vec::with_capacity(subs.len());
        for sub in subs {
            if self.op_of(sub) == op {
                all.extend_from_slice(&self.nodes[sub].sub);
                self.reuse(sub);
            } else {
                all.push(sub);
            }
        }
        if op == Op::Alternate {
            all = self.factor(all)?;
            if let [only] = all[..] {
                self.reuse(id);
                return Ok(only);
            }
        }
        self.nodes[id].sub = all;
        Ok(id)
    }

    // ---- common prefixes of alternatives ----

    fn factor(&mut self, sub: Vec<Id>) -> Result<Vec<Id>, Stop> {
        if sub.len() < 2 {
            return Ok(sub);
        }
        let sub = self.factor_strings(sub)?;
        let sub = self.factor_classes(sub)?;
        let sub = self.join_characters(sub);

        // Round 4: runs of empty matches become one.
        let empty = |id: Option<&Id>| id.is_some_and(|&id| self.op_of(id) == Op::EmptyMatch);
        Ok((0..sub.len())
            .filter(|&i| !(empty(sub.get(i)) && empty(sub.get(i + 1))))
            .map(|i| sub[i])
            .collect())
    }

    /// Round 1: common literal prefixes.
    fn factor_strings(&mut self, sub: Vec<Id>) -> Result<Vec<Id>, Stop> {
        let mut out = Vec::new();
        let mut start = 0;
        let (mut prefix, mut prefix_flags) = (Vec::new(), 0);
        for i in 0..=sub.len() {
            let (mut text, mut flags) = (Vec::new(), 0);
            if let Some(&id) = sub.get(i) {
                (text, flags) = self.leading_string(id);
                if flags == prefix_flags {
                    let same = prefix.iter().zip(&text).take_while(|(a, b)| a == b).count();
                    if same > 0 {
                        prefix.truncate(same);
                        continue;
                    }
                }
            }
            if i == start + 1 {
                out.push(sub[start]);
            } else if i > start {
                let head = self.new_node(Op::Literal);
                self.nodes[head].flags = prefix_flags;
                self.nodes[head].rune = prefix.clone();
                let mut rest = Vec::with_capacity(i - start);
                for &id in &sub[start..i] {
                    let id = self.remove_leading_string(id, prefix.len());
                    self.check_limits(id)?;
                    rest.push(id);
                }
                out.push(self.prefixed(head, rest)?);
            }
            start = i;
            (prefix, prefix_flags) = (text, flags);
        }
        Ok(out)
    }

    /// Round 2: a common first character class, or a fixed repeat of one.
    fn factor_classes(&mut self, sub: Vec<Id>) -> Result<Vec<Id>, Stop> {
        let mut out = Vec::new();
        let mut start = 0;
        let mut first: Option<Id> = None;
        for i in 0..=sub.len() {
            let mut next = None;
            if let Some(&id) = sub.get(i) {
                next = self.leading_node(id);
                if let (Some(a), Some(b)) = (first, next) {
                    if self.equal(a, b) && self.is_factor(a) {
                        continue;
                    }
                }
            }
            if i == start + 1 {
                out.push(sub[start]);
            } else if i > start {
                let head = first.expect("a run has a common first node");
                let mut rest = Vec::with_capacity(i - start);
                for (j, &id) in sub[start..i].iter().enumerate() {
                    // the head came from the first of them
                    let id = self.remove_leading_node(id, j != 0);
                    self.check_limits(id)?;
                    rest.push(id);
                }
                out.push(self.prefixed(head, rest)?);
            }
            start = i;
            first = next;
        }
        Ok(out)
    }

    fn is_factor(&self, id: Id) -> bool {
        let node = &self.nodes[id];
        self.is_char_class(id)
            || node.op == Op::Repeat && node.min == node.max && self.is_char_class(node.sub[0])
    }

    fn prefixed(&mut self, head: Id, rest: Vec<Id>) -> Result<Id, Stop> {
        let tail = self.collapse(rest, Op::Alternate)?;
        let id = self.new_node(Op::Concat);
        self.nodes[id].sub = vec![head, tail];
        Ok(id)
    }

    /// Round 3: runs of single characters and classes become one class.
    fn join_characters(&mut self, mut sub: Vec<Id>) -> Vec<Id> {
        let mut out = Vec::new();
        let mut start = 0;
        for i in 0..=sub.len() {
            if i < sub.len() && self.is_char_class(sub[i]) {
                continue;
            }
            if i > start {
                // start with the most complex one
                let mut max = start;
                for j in start + 1..i {
                    let (a, b) = (&self.nodes[sub[max]], &self.nodes[sub[j]]);
                    if (a.op, a.rune.len()) < (b.op, b.rune.len()) {
                        max = j;
                    }
                }
                if i > start + 1 {
                    sub.swap(start, max);
                    for j in start + 1..i {
                        self.merge_char_class(sub[start], sub[j]);
                        self.reuse(sub[j]);
                    }
                    self.clean_alt(sub[start]);
                }
                out.push(sub[start]);
            }
            out.extend(sub.get(i));
            start = i + 1;
        }
        out
    }

    fn leading_string(&self, id: Id) -> (Vec<i32>, Flags) {
        let mut node = &self.nodes[id];
        if node.op == Op::Concat {
            node = &self.nodes[node.sub[0]];
        }
        if node.op != Op::Literal {
            return (Vec::new(), 0);
        }
        (node.rune.clone(), node.flags & FOLD_CASE)
    }

    fn remove_leading_string(&mut self, id: Id, n: usize) -> Id {
        match self.op_of(id) {
            Op::Concat => {
                let sub = self.nodes[id].sub[0];
                self.remove_leading_string(sub, n);
                if self.op_of(sub) == Op::EmptyMatch {
                    self.reuse(sub);
                    return self.drop_first(id);
                }
            }
            Op::Literal => {
                let node = &mut self.nodes[id];
                node.rune.drain(..n);
                if node.rune.is_empty() {
                    node.op = Op::EmptyMatch;
                }
            }
            _ => {}
        }
        id
    }

    /// A concatenation without its first part.
    fn drop_first(&mut self, id: Id) -> Id {
        self.nodes[id].sub.remove(0);
        if let [only] = self.nodes[id].sub[..] {
            self.reuse(id);
            return only;
        }
        id
    }

    fn leading_node(&self, id: Id) -> Option<Id> {
        let node = &self.nodes[id];
        let first = if node.op == Op::Concat {
            node.sub[0]
        } else {
            id
        };
        (self.op_of(first) != Op::EmptyMatch).then_some(first)
    }

    fn remove_leading_node(&mut self, id: Id, reuse: bool) -> Id {
        if self.op_of(id) == Op::Concat {
            if reuse {
                self.reuse(self.nodes[id].sub[0]);
            }
            return self.drop_first(id);
        }
        if reuse {
            self.reuse(id);
        }
        self.new_node(Op::EmptyMatch)
    }

    /// go `Regexp.Equal`.
    fn equal(&self, x: Id, y: Id) -> bool {
        let (a, b) = (&self.nodes[x], &self.nodes[y]);
        let same_flag = |flag| a.flags & flag == b.flags & flag;
        a.op == b.op
            && match a.op {
                Op::EndText => same_flag(WAS_DOLLAR),
                Op::Literal | Op::CharClass => same_flag(FOLD_CASE) && a.rune == b.rune,
                Op::Star | Op::Plus | Op::Quest | Op::Repeat => {
                    same_flag(NON_GREEDY) && (a.min, a.max) == (b.min, b.max)
                }
                Op::Capture => a.cap == b.cap,
                _ => true,
            }
            && a.sub.len() == b.sub.len()
            && a.sub.iter().zip(&b.sub).all(|(&s, &t)| self.equal(s, t))
    }

    /// Whether the node is one character, a class or `.`.
    fn is_char_class(&self, id: Id) -> bool {
        let node = &self.nodes[id];
        match node.op {
            Op::Literal => node.rune.len() == 1,
            op => matches!(op, Op::CharClass | Op::AnyCharNotNl | Op::AnyChar),
        }
    }

    fn matches_newline(&self, id: Id) -> bool {
        let node = &self.nodes[id];
        match node.op {
            Op::Literal => node.rune == [10],
            Op::CharClass => node.rune.chunks(2).any(|r| r[0] <= 10 && 10 <= r[1]),
            op => op == Op::AnyChar,
        }
    }

    /// Adds `src` to `dst`, which is not the simpler of the two.
    fn merge_char_class(&mut self, dst: Id, src: Id) {
        let source = self.nodes[src].clone();
        let newline = self.matches_newline(src);
        let node = &mut self.nodes[dst];
        match node.op {
            Op::AnyCharNotNl if newline => node.op = Op::AnyChar,
            Op::CharClass if source.op == Op::Literal => {
                append_literal(&mut node.rune, source.rune[0], source.flags);
            }
            Op::CharClass => append_class(&mut node.rune, &source.rune),
            Op::Literal if source.rune != node.rune || source.flags != node.flags => {
                node.op = Op::CharClass;
                let own = std::mem::take(&mut node.rune);
                append_literal(&mut node.rune, own[0], node.flags);
                append_literal(&mut node.rune, source.rune[0], source.flags);
            }
            _ => {}
        }
    }

    // ---- `|` and `)` ----

    fn parse_vertical_bar(&mut self) -> Result<(), Stop> {
        self.concat()?;
        if self.swap_vertical_bar() {
            return Ok(());
        }
        self.op(Op::VerticalBar)
    }

    /// Moves the top of the stack below the `|` under it, if there is one.
    fn swap_vertical_bar(&mut self) -> bool {
        let n = self.stack.len();
        if n < 2 || self.op_of(self.stack[n - 2]) != Op::VerticalBar {
            return false;
        }
        if n >= 3 {
            let (mut top, mut low) = (self.stack[n - 1], self.stack[n - 3]);
            if self.is_char_class(top) && self.is_char_class(low) {
                if self.op_of(top) > self.op_of(low) {
                    std::mem::swap(&mut top, &mut low);
                    self.stack[n - 3] = low;
                }
                self.merge_char_class(low, top);
                self.reuse(top);
                self.stack.pop();
                return true;
            }
            self.clean_alt(low);
        }
        self.stack.swap(n - 1, n - 2);
        true
    }

    /// Ends the alternation on top of the stack.
    fn end_alternation(&mut self) -> Result<(), Stop> {
        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()
    }

    fn parse_right_paren(&mut self) -> Result<(), Stop> {
        self.end_alternation()?;
        let [.., paren, inner] = self.stack[..] else {
            return error(UNEXPECTED_PAREN, self.whole);
        };
        self.stack.truncate(self.stack.len() - 2);
        if self.op_of(paren) != Op::LeftParen {
            return error(UNEXPECTED_PAREN, self.whole);
        }
        self.flags = self.nodes[paren].flags;
        if self.nodes[paren].cap == 0 {
            return self.push(inner);
        }
        self.nodes[paren].op = Op::Capture;
        self.nodes[paren].sub = vec![inner];
        self.push(paren)
    }

    // ---- the text ----

    fn parse(&mut self) -> Result<Id, Stop> {
        let mut t = self.whole;
        let mut last_repeat = None;
        while let Some(&c) = t.first() {
            let mut repeat = None;
            match c {
                b'(' if t.get(1) == Some(&b'?') => {
                    t = self.parse_perl_flags(t)?;
                }
                b'(' => {
                    self.left_paren()?;
                    t = &t[1..];
                }
                b'|' => {
                    self.parse_vertical_bar()?;
                    t = &t[1..];
                }
                b')' => {
                    self.parse_right_paren()?;
                    t = &t[1..];
                }
                b'^' | b'$' | b'.' => {
                    let id = match (c, self.flags) {
                        (b'^', f) if f & ONE_LINE != 0 => self.new_node(Op::BeginText),
                        (b'^', _) => self.new_node(Op::BeginLine),
                        (b'$', f) if f & ONE_LINE != 0 => self.new_node(Op::EndText),
                        (b'$', _) => self.new_node(Op::EndLine),
                        (_, f) if f & DOT_NL != 0 => self.new_node(Op::AnyChar),
                        _ => self.new_node(Op::AnyCharNotNl),
                    };
                    let dollar = self.op_of(id) == Op::EndText;
                    self.nodes[id].flags = self.flags | if dollar { WAS_DOLLAR } else { 0 };
                    self.push(id)?;
                    t = &t[1..];
                }
                b'[' => t = self.parse_class(t)?,
                b'*' | b'+' | b'?' => {
                    let op = match c {
                        b'*' => Op::Star,
                        b'+' => Op::Plus,
                        _ => Op::Quest,
                    };
                    repeat = Some(t);
                    t = self.repeat(op, (0, 0), t, &t[1..], last_repeat)?;
                }
                b'{' => match parse_repeat(t) {
                    None => {
                        self.literal(i32::from(b'{'))?;
                        t = &t[1..];
                    }
                    Some((min, max, after)) => {
                        if !(0..=1000).contains(&min) || max > 1000 || max >= 0 && min > max {
                            return error(REPEAT_SIZE, &t[..t.len() - after.len()]);
                        }
                        repeat = Some(t);
                        t = self.repeat(Op::Repeat, (min, max), t, after, last_repeat)?;
                    }
                },
                b'\\' => t = self.parse_backslash(t)?,
                _ => {
                    let (rune, rest) = next_rune(t)?;
                    self.literal(rune)?;
                    t = rest;
                }
            }
            last_repeat = repeat;
        }
        self.end_alternation()?;
        match self.stack[..] {
            [root] => Ok(root),
            _ => error(MISSING_PAREN, self.whole),
        }
    }

    fn left_paren(&mut self) -> Result<(), Stop> {
        self.num_cap += 1;
        let id = self.new_node(Op::LeftParen);
        let node = &mut self.nodes[id];
        (node.flags, node.cap) = (self.flags, self.num_cap);
        self.push(id)
    }

    fn parse_backslash<'t>(&mut self, t: &'t [u8]) -> Result<&'t [u8], Stop> {
        if t.len() >= 2 {
            let op = match t[1] {
                b'A' => Some(Op::BeginText),
                b'b' => Some(Op::WordBoundary),
                b'B' => Some(Op::NoWordBoundary),
                b'z' => Some(Op::EndText),
                b'C' => return error(ESCAPE, &t[..2]),
                b'Q' => {
                    let text = &t[2..];
                    let end = text.windows(2).position(|w| w == b"\\E");
                    let (mut lit, rest) = match end {
                        Some(end) => (&text[..end], &text[end + 2..]),
                        None => (text, &text[text.len()..]),
                    };
                    while !lit.is_empty() {
                        let (rune, next) = next_rune(lit)?;
                        self.literal(rune)?;
                        lit = next;
                    }
                    return Ok(rest);
                }
                _ => None,
            };
            if let Some(op) = op {
                self.op(op)?;
                return Ok(&t[2..]);
            }
        }
        let id = self.new_node(Op::CharClass);
        self.nodes[id].flags = self.flags;
        let mut class = Vec::new();
        let rest = match self.parse_unicode_class(t, &mut class)? {
            Some(rest) => Some(rest),
            None => self.parse_perl_class(t, &mut class),
        };
        if let Some(rest) = rest {
            self.nodes[id].rune = class;
            self.push(id)?;
            return Ok(rest);
        }
        self.reuse(id);
        let (rune, rest) = parse_escape(t)?;
        self.literal(rune)?;
        Ok(rest)
    }

    /// `(?P<name>`, `(?<name>`, `(?flags)`, `(?flags:`.
    fn parse_perl_flags<'t>(&mut self, s: &'t [u8]) -> Result<&'t [u8], Stop> {
        let name_at = if s.len() > 4 && s[2..].starts_with(b"P<") {
            Some(4)
        } else if s.len() > 3 && s[2] == b'<' {
            Some(3)
        } else {
            None
        };
        if let Some(name_at) = name_at {
            let Some(end) = s.iter().position(|&c| c == b'>') else {
                check_utf8(s)?;
                return error(NAMED_CAPTURE, s);
            };
            let name = &s[name_at..end];
            check_utf8(name)?;
            let valid = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
            if name.is_empty() || !name.iter().all(valid) {
                return error(NAMED_CAPTURE, &s[..=end]);
            }
            self.left_paren()?;
            return Ok(&s[end + 1..]);
        }

        let mut t = &s[2..];
        let mut flags = self.flags;
        let mut negative = false;
        let mut saw_flag = false;
        while !t.is_empty() {
            let (c, rest) = next_rune(t)?;
            t = rest;
            match u8::try_from(c).unwrap_or(0) {
                b'i' => flags |= FOLD_CASE,
                b'm' => flags &= !ONE_LINE,
                b's' => flags |= DOT_NL,
                b'U' => flags |= NON_GREEDY,
                b'-' if !negative => {
                    negative = true;
                    // so that the flags that follow are switched off
                    flags = !flags;
                    saw_flag = false;
                    continue;
                }
                end @ (b':' | b')') if !negative || saw_flag => {
                    if negative {
                        flags = !flags;
                    }
                    if end == b':' {
                        self.op(Op::LeftParen)?;
                    }
                    self.flags = flags;
                    return Ok(t);
                }
                _ => break,
            }
            saw_flag = true;
        }
        error(PERL_OP, &s[..s.len() - t.len()])
    }

    /// `\d` and the like, appended to `class`.
    fn parse_perl_class<'t>(&self, s: &'t [u8], class: &mut Vec<i32>) -> Option<&'t [u8]> {
        if s.first() != Some(&b'\\') {
            return None;
        }
        let c = *s.get(1)?;
        let group = posix_group(match c.to_ascii_lowercase() {
            b'd' => "digit",
            b's' => "perl space",
            b'w' => "word",
            _ => return None,
        })?;
        self.append_group(class, group, c.is_ascii_uppercase());
        Some(&s[2..])
    }

    /// `[:alnum:]` and the like, appended to `class`.
    fn parse_named_class<'t>(
        &self,
        s: &'t [u8],
        class: &mut Vec<i32>,
    ) -> Result<Option<&'t [u8]>, Stop> {
        if !s.starts_with(b"[:") {
            return Ok(None);
        }
        let Some(end) = s[2..].windows(2).position(|w| w == b":]") else {
            return Ok(None);
        };
        let (name, rest) = (&s[2..2 + end], &s[end + 4..]);
        let (negate, name) = match name.strip_prefix(b"^") {
            Some(name) => (true, name),
            None => (false, name),
        };
        let group = std::str::from_utf8(name)
            .ok()
            .filter(|n| *n != "perl space");
        let Some(group) = group.and_then(posix_group) else {
            return error(CHAR_RANGE, &s[..end + 4]);
        };
        self.append_group(class, group, negate);
        Ok(Some(rest))
    }

    fn append_group(&self, class: &mut Vec<i32>, group: &[i32], negate: bool) {
        let mut group = group.to_vec();
        if self.flags & FOLD_CASE != 0 {
            let mut folded = Vec::new();
            for r in group.chunks(2) {
                append_folded_range(&mut folded, r[0], r[1]);
            }
            clean_class(&mut folded);
            group = folded;
        }
        if negate {
            append_negated_class(class, &group);
        } else {
            append_class(class, &group);
        }
    }

    /// `\p{Greek}` and the like, appended to `class`.
    fn parse_unicode_class<'t>(
        &self,
        s: &'t [u8],
        class: &mut Vec<i32>,
    ) -> Result<Option<&'t [u8]>, Stop> {
        let mut negate = match s {
            [b'\\', b'p', ..] => false,
            [b'\\', b'P', ..] => true,
            _ => return Ok(None),
        };
        let (c, mut rest) = next_rune(&s[2..])?;
        let mut name = &s[2..s.len() - rest.len()];
        if c == i32::from(b'{') {
            let Some(end) = s.iter().position(|&c| c == b'}') else {
                check_utf8(s)?;
                return error(CHAR_RANGE, s);
            };
            rest = &s[end + 1..];
            name = &s[3..end];
            check_utf8(name)?;
        }
        if let Some(positive) = name.strip_prefix(b"^") {
            negate = !negate;
            name = positive;
        }
        let Some(table) = unicode_table(name, self.flags & FOLD_CASE != 0) else {
            return error(CHAR_RANGE, &s[..s.len() - rest.len()]);
        };
        if negate {
            append_negated_class(class, &table);
        } else {
            append_class(class, &table);
        }
        Ok(Some(rest))
    }

    fn parse_class<'t>(&mut self, s: &'t [u8]) -> Result<&'t [u8], Stop> {
        let mut t = &s[1..];
        let id = self.new_node(Op::CharClass);
        self.nodes[id].flags = self.flags;
        let mut class = Vec::new();
        let negate = t.first() == Some(&b'^');
        if negate {
            t = &t[1..];
        }
        let mut first = true; // ] is an ordinary first character
        while first || t.first() != Some(&b']') {
            first = false;
            if t.len() > 2 {
                if let Some(rest) = self.parse_named_class(t, &mut class)? {
                    t = rest;
                    continue;
                }
            }
            if let Some(rest) = self.parse_unicode_class(t, &mut class)? {
                t = rest;
                continue;
            }
            if let Some(rest) = self.parse_perl_class(t, &mut class) {
                t = rest;
                continue;
            }
            let range = t;
            let (lo, rest) = parse_class_char(t, s)?;
            t = rest;
            let mut hi = lo;
            // [a-] is a or -
            if t.len() >= 2 && t[0] == b'-' && t[1] != b']' {
                (hi, t) = parse_class_char(&t[1..], s)?;
                if hi < lo {
                    return error(CHAR_RANGE, &range[..range.len() - t.len()]);
                }
            }
            if self.flags & FOLD_CASE == 0 {
                append_range(&mut class, lo, hi);
            } else {
                append_folded_range(&mut class, lo, hi);
            }
        }
        clean_class(&mut class);
        if negate {
            let positive = std::mem::take(&mut class);
            append_negated_class(&mut class, &positive);
        }
        self.nodes[id].rune = class;
        self.push(id)?;
        Ok(&t[1..])
    }

    // ---- the syntax of the `regex` crate ----

    fn write(&self, id: Id, out: &mut String) {
        let node = &self.nodes[id];
        match node.op {
            Op::EmptyMatch => {}
            Op::Literal => {
                for &rune in &node.rune {
                    let mut class = Vec::new();
                    append_literal(&mut class, rune, node.flags);
                    write_class(&class, out);
                }
            }
            Op::CharClass => write_class(&node.rune, out),
            Op::AnyCharNotNl => out.push_str(r"[^\n]"),
            Op::AnyChar => out.push_str(r"[\s\S]"),
            Op::BeginLine => out.push_str("(?m:^)"),
            Op::EndLine => out.push_str("(?m:$)"),
            Op::BeginText => out.push_str(r"\A"),
            Op::EndText => out.push_str(r"\z"),
            Op::WordBoundary => out.push_str(r"\b"),
            Op::NoWordBoundary => out.push_str(r"\B"),
            // nothing asks what a group matched
            Op::Capture => self.write(node.sub[0], out),
            Op::Star | Op::Plus | Op::Quest | Op::Repeat => {
                self.write_group(node.sub[0], out);
                match (node.op, node.max) {
                    (Op::Star, _) => out.push('*'),
                    (Op::Plus, _) => out.push('+'),
                    (Op::Quest, _) => out.push('?'),
                    (_, -1) => write!(out, "{{{},}}", node.min).expect("a String"),
                    (_, max) => write!(out, "{{{},{max}}}", node.min).expect("a String"),
                }
                if node.flags & NON_GREEDY != 0 {
                    out.push('?');
                }
            }
            Op::Concat => {
                for &sub in &node.sub {
                    self.write_group(sub, out);
                }
            }
            Op::Alternate => {
                for (i, &sub) in node.sub.iter().enumerate() {
                    if i > 0 {
                        out.push('|');
                    }
                    self.write(sub, out);
                }
            }
            Op::LeftParen | Op::VerticalBar => unreachable!("not in a finished tree"),
        }
    }

    fn write_group(&self, id: Id, out: &mut String) {
        out.push_str("(?:");
        self.write(id, out);
        out.push(')');
    }
}

fn write_class(class: &[i32], out: &mut String) {
    let start = out.len();
    out.push('[');
    for range in class.chunks(2) {
        // a surrogate is not a character of any text
        let ends = match (range[0], range[1]) {
            (0xD800..=0xDFFF, 0xD800..=0xDFFF) => continue,
            (lo @ 0xD800..=0xDFFF, hi) => (lo.max(0xE000), hi),
            (lo, hi @ 0xD800..=0xDFFF) => (lo, hi.min(0xD7FF)),
            ends => ends,
        };
        write!(out, r"\x{{{:x}}}-\x{{{:x}}}", ends.0, ends.1).expect("a String");
    }
    if out.len() == start + 1 {
        out.push_str(r"^\s\S");
    }
    out.push(']');
}

/// `{min}`, `{min,}` (`max` -1) or `{min,max}`, and what follows; `min` is -1 if
/// a number is too big.
fn parse_repeat(s: &[u8]) -> Option<(i32, i32, &[u8])> {
    let (mut min, mut s) = parse_int(&s[1..])?;
    let mut max = min;
    if let Some(rest) = s.strip_prefix(b",") {
        s = rest;
        if s.first() == Some(&b'}') {
            max = -1;
        } else {
            (max, s) = parse_int(s)?;
            if max < 0 {
                min = -1;
            }
        }
    }
    Some((min, max, s.strip_prefix(b"}")?))
}

/// A decimal number without leading zeros; -1 if it is too big.
fn parse_int(s: &[u8]) -> Option<(i32, &[u8])> {
    let digits = s.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 1 && s[0] == b'0' {
        return None;
    }
    let mut n = 0;
    for &c in &s[..digits] {
        if n >= 100_000_000 {
            n = -1;
            break;
        }
        n = n * 10 + i32::from(c - b'0');
    }
    Some((n, &s[digits..]))
}

/// go `nextRune`: the end of the text is U+FFFD, an invalid byte an error.
fn next_rune(s: &[u8]) -> Result<(i32, &[u8]), Stop> {
    if s.is_empty() {
        return Ok((0xFFFD, s));
    }
    let decoded = (1..=s.len().min(4)).find_map(|n| {
        let c = std::str::from_utf8(&s[..n]).ok()?.chars().next()?;
        Some((c as i32, &s[n..]))
    });
    decoded.map_or_else(|| error(UTF8, s), Ok)
}

fn check_utf8(mut s: &[u8]) -> Result<(), Stop> {
    while !s.is_empty() {
        s = next_rune(s)?.1;
    }
    Ok(())
}

fn parse_class_char<'t>(s: &'t [u8], class: &[u8]) -> Result<(i32, &'t [u8]), Stop> {
    match s.first() {
        None => error(MISSING_BRACKET, class),
        Some(b'\\') => parse_escape(s),
        Some(_) => next_rune(s),
    }
}

/// The character that `\...` at the start of `s` stands for.
fn parse_escape(s: &[u8]) -> Result<(i32, &[u8]), Stop> {
    if s.len() == 1 {
        return error(TRAILING_BACKSLASH, b"");
    }
    let (c, mut t) = next_rune(&s[1..])?;
    let octal = |t: &[u8]| t.first().is_some_and(|c| (b'0'..=b'7').contains(c));
    match u8::try_from(c).unwrap_or(0xFF) {
        c @ 0..=0x7F if !c.is_ascii_alphanumeric() => return Ok((i32::from(c), t)),
        c @ b'0'..=b'7' if c == b'0' || octal(t) => {
            let mut rune = i32::from(c - b'0');
            for _ in 1..3 {
                if !octal(t) {
                    break;
                }
                rune = rune * 8 + i32::from(t[0] - b'0');
                t = &t[1..];
            }
            return Ok((rune, t));
        }
        b'x' if !t.is_empty() => {
            let (c, rest) = next_rune(t)?;
            t = rest;
            if c == i32::from(b'{') {
                let mut rune = 0;
                let mut digits = 0;
                while !t.is_empty() {
                    let (c, rest) = next_rune(t)?;
                    t = rest;
                    if c == i32::from(b'}') {
                        if digits > 0 {
                            return Ok((rune, t));
                        }
                        break;
                    }
                    let Some(v) = unhex(c) else { break };
                    rune = rune * 16 + v;
                    if rune > MAX_RUNE {
                        break;
                    }
                    digits += 1;
                }
            } else {
                let (d, rest) = next_rune(t)?;
                t = rest;
                if let (Some(x), Some(y)) = (unhex(c), unhex(d)) {
                    return Ok((x * 16 + y, t));
                }
            }
        }
        b'a' => return Ok((7, t)),
        b'f' => return Ok((12, t)),
        b'n' => return Ok((10, t)),
        b'r' => return Ok((13, t)),
        b't' => return Ok((9, t)),
        b'v' => return Ok((11, t)),
        _ => {}
    }
    error(ESCAPE, &s[..s.len() - t.len()])
}

fn unhex(c: i32) -> Option<i32> {
    let digit = char::from_u32(c.try_into().ok()?)?.to_digit(16)?;
    Some(digit as i32)
}

// ---- classes: sorted or unsorted pairs of first and last character ----

fn clean_class(class: &mut Vec<i32>) {
    let mut ranges: Vec<_> = class.chunks(2).map(|r| (r[0], r[1])).collect();
    ranges.sort_by_key(|&(lo, hi)| (lo, -hi));
    class.clear();
    for (lo, hi) in ranges {
        match class.last_mut() {
            Some(last) if lo <= *last + 1 => *last = hi.max(*last),
            _ => class.extend([lo, hi]),
        }
    }
}

fn append_literal(class: &mut Vec<i32>, rune: i32, flags: Flags) {
    if flags & FOLD_CASE != 0 {
        append_folded_range(class, rune, rune);
    } else {
        append_range(class, rune, rune);
    }
}

/// Appends a range, or widens one of the last two that it touches.
fn append_range(class: &mut Vec<i32>, lo: i32, hi: i32) {
    for last in class.rchunks_mut(2).take(2) {
        if lo <= last[1] + 1 && last[0] <= hi + 1 {
            last[0] = last[0].min(lo);
            last[1] = last[1].max(hi);
            return;
        }
    }
    class.extend([lo, hi]);
}

fn append_folded_range(class: &mut Vec<i32>, mut lo: i32, mut hi: i32) {
    if lo <= MIN_FOLD && hi >= MAX_FOLD || hi < MIN_FOLD || lo > MAX_FOLD {
        return append_range(class, lo, hi);
    }
    if lo < MIN_FOLD {
        append_range(class, lo, MIN_FOLD - 1);
        lo = MIN_FOLD;
    }
    if hi > MAX_FOLD {
        append_range(class, MAX_FOLD + 1, hi);
        hi = MAX_FOLD;
    }
    for c in lo..=hi {
        append_range(class, c, c);
        let mut fold = simple_fold(c);
        while fold != c {
            append_range(class, fold, fold);
            fold = simple_fold(fold);
        }
    }
}

fn append_class(class: &mut Vec<i32>, other: &[i32]) {
    for range in other.chunks(2) {
        append_range(class, range[0], range[1]);
    }
}

fn append_negated_class(class: &mut Vec<i32>, other: &[i32]) {
    let mut next = 0;
    for range in other.chunks(2) {
        if next < range[0] {
            append_range(class, next, range[0] - 1);
        }
        next = range[1] + 1;
    }
    if next <= MAX_RUNE {
        append_range(class, next, MAX_RUNE);
    }
}

/// go `unicode.SimpleFold` for the letters that fold to an ASCII one.
fn simple_fold(c: i32) -> i32 {
    const LONG_S: i32 = 0x17F;
    const KELVIN: i32 = 0x212A;
    match c {
        0x41..=0x5A => c + 32,
        0x6B => KELVIN,
        KELVIN => 0x4B,
        0x73 => LONG_S,
        LONG_S => 0x53,
        0x61..=0x7A => c - 32,
        _ => c,
    }
}

fn min_fold_rune(c: i32) -> i32 {
    let mut min = c;
    let mut fold = simple_fold(c);
    while fold != c {
        min = min.min(fold);
        fold = simple_fold(fold);
    }
    min
}

/// The class `[:name:]`; `\s` lacks one character of `[:space:]`.
fn posix_group(name: &str) -> Option<&'static [i32]> {
    Some(match name {
        "alnum" => &[0x30, 0x39, 0x41, 0x5A, 0x61, 0x7A],
        "alpha" => &[0x41, 0x5A, 0x61, 0x7A],
        "ascii" => &[0, 0x7F],
        "blank" => &[9, 9, 0x20, 0x20],
        "cntrl" => &[0, 0x1F, 0x7F, 0x7F],
        "digit" => &[0x30, 0x39],
        "graph" => &[0x21, 0x7E],
        "lower" => &[0x61, 0x7A],
        "print" => &[0x20, 0x7E],
        "punct" => &[0x21, 0x2F, 0x3A, 0x40, 0x5B, 0x60, 0x7B, 0x7E],
        "space" => &[9, 13, 0x20, 0x20],
        "perl space" => &[9, 10, 12, 13, 0x20, 0x20],
        "upper" => &[0x41, 0x5A],
        "word" => &[0x30, 0x39, 0x41, 0x5A, 0x5F, 0x5F, 0x61, 0x7A],
        "xdigit" => &[0x30, 0x39, 0x41, 0x46, 0x61, 0x66],
        _ => return None,
    })
}

/// The class that go knows as `name`, with its characters beyond ASCII as one
/// range that stands for them.
fn unicode_table(name: &[u8], fold: bool) -> Option<Vec<i32>> {
    static TABLES: OnceLock<HashMap<&str, [u128; 2]>> = OnceLock::new();
    // Written by `tools/address-oracle/run.sh`: the canonical name and, if there
    // are any, the ASCII members as bits, without and with case folding.
    let tables = TABLES.get_or_init(|| {
        let bits = |hex: Option<&str>| {
            hex.map_or(0, |h| {
                u128::from_str_radix(h, 16).expect("a generated mask")
            })
        };
        include_str!("go_unicode_tables.txt")
            .lines()
            .filter_map(|line| {
                let mut words = line.split(' ');
                Some((words.next()?, [bits(words.next()), bits(words.next())]))
            })
            .collect()
    });
    // go `canonicalName`
    let mut canonical = String::with_capacity(name.len());
    for &c in name.iter().filter(|c| !b"_- ".contains(c)) {
        let c = char::from(c);
        canonical.push(if canonical.is_empty() {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        });
    }
    let mask = tables.get(canonical.as_str())?[usize::from(fold)];
    let mut class = Vec::new();
    for c in (0..128).filter(|c| mask >> c & 1 != 0) {
        append_range(&mut class, c, c);
    }
    if canonical != "Ascii" {
        append_range(&mut class, 0x80, MAX_RUNE);
    }
    Some(class)
}
