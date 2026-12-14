//! The profile engine: rules, rows and their messages, binding, expansion
//! values, trace, checks, follow-up links. Produces
//! `Report<Raw, ConfigText, Gap>`.
//!
//! Depends on `urdr-model`, `urdr-config` and `urdr-decode`. Must not depend
//! on `urdr-sanitize`, `urdr-source`, `urdr-render` or any network crate.

mod checks;
mod entity;
mod identity;
mod input;
mod rule;
mod trace;

use input::Input;

use std::collections::{BTreeMap, HashSet};

use jiff::Timestamp;
use urdr_config::pattern;
use urdr_config::profile::{self, Bind, Create, Profile};
use urdr_config::template;
use urdr_config::text::ConfigText;
use urdr_model::id::{ExternalId, InternalId, identify};
use urdr_model::message::Message;
use urdr_model::norm::NormText;
use urdr_model::raw::{FieldRef, Gap, Origin, Raw};
use urdr_model::report::{Event, Header, Outcome, Part, Report, Row, ServiceCount};
use urdr_model::tree::Tree;

/// A group's value and, for one read from a field, where it was read.
/// Rows and events compare and filter by the text alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) text: String,
    pub(crate) field: Option<FieldRef>,
}

impl Value {
    /// A value taken from the text, which has no field.
    pub(crate) fn plain(text: &str) -> Self {
        Self {
            text: text.to_string(),
            field: None,
        }
    }

    /// The value as the report carries it, with the group it fills.
    pub(crate) fn raw(&self, group: &str) -> Raw {
        gathered(group, [self]).expect("one value")
    }
}

/// One value standing for several, as a link or a check shows it: the text
/// of the first, and every field any of them was read from, so the order
/// of rows never decides how it is protected.
pub(crate) fn gathered<'a>(
    group: &str,
    values: impl IntoIterator<Item = &'a Value>,
) -> Option<Raw> {
    let mut values = values.into_iter();
    let first = values.next()?;
    let reads = unique_reads(
        first
            .field
            .iter()
            .chain(values.filter_map(|value| value.field.as_ref())),
    );
    let group = group.to_string();
    let origin = if reads.is_empty() {
        Origin::Group(group)
    } else {
        Origin::Field {
            group,
            reads,
            own: first.field.clone(),
        }
    };
    Some(Raw {
        text: first.text.as_str().into(),
        origin,
    })
}

impl AsRef<str> for Value {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// Each read once, in the order it first comes; a large group of records
/// stays linear.
pub(crate) fn unique_reads<'a>(reads: impl Iterator<Item = &'a FieldRef>) -> Vec<FieldRef> {
    let mut seen: HashSet<&FieldRef> = HashSet::new();
    let mut unique = Vec::new();
    for read in reads {
        if seen.insert(read) {
            unique.push(read.clone());
        }
    }
    unique
}

type Groups = BTreeMap<String, Value>;

/// Text beyond this is not matched (profiles.md, "Regexes"); the header
/// counts the messages cut.
pub const MATCH_LIMIT: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// The key itself is not echoed: it may be a value.
    #[error("key does not match the format of the profile")]
    Key,
    #[error("{0}")]
    Pattern(String),
}

/// A profile compiled for one key.
pub struct Engine<'p> {
    profile: &'p Profile,
    key: String,
    entity: Option<entity::Entity>,
    rules: Vec<rule::Rule>,
    /// The expansion field and its `match`.
    expand: Option<(String, regex::Regex)>,
    filter: Option<Filter>,
}

pub(crate) struct RowState {
    pub(crate) values: Groups,
    pub(crate) start: Timestamp,
    /// The message that created the row, and its stage.
    pub(crate) origin: ExternalId,
    pub(crate) origin_stage: String,
    pub(crate) messages: Vec<ExternalId>,
    pub(crate) events: Vec<Event<Raw, ConfigText>>,
    /// The stage of each event message; other messages are at their service.
    pub(crate) stages: BTreeMap<ExternalId, String>,
    /// Whether each message is bound to the row without doubt: the origin,
    /// an event that is not `(ambiguous)`, a mention with one candidate row.
    pub(crate) certain: BTreeMap<ExternalId, bool>,
}

impl RowState {
    fn bind(&mut self, message: ExternalId, certain: bool) {
        self.messages.push(message);
        *self.certain.entry(message).or_insert(false) |= certain;
    }
}

/// The values an expansion fetches by: valid ones, deduplicated and in
/// order, and the number of other values of the field that failed `match`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    pub values: Vec<String>,
    pub skipped: usize,
}

/// Rows and the events no row took, before trace and checks.
struct Built {
    rows: Vec<RowState>,
    unattached: Vec<Event<Raw, ConfigText>>,
    roots: Vec<Option<String>>,
}

/// What the passes of `build` read, by message position: the first rule
/// that matched, the entities mentioned, whether the expansion fetch
/// brought the message.
struct Scan<'m> {
    messages: &'m [&'m Message],
    matched: Vec<Option<(usize, Groups)>>,
    mentions: Vec<Vec<Groups>>,
    expanded: &'m [bool],
}

/// What the passes of `build` write: rows, the events no row took, and
/// which messages a rule or a new row classified.
struct Bound {
    rows: Vec<RowState>,
    unattached: Vec<Event<Raw, ConfigText>>,
    classified: Vec<bool>,
}

/// The report, and what the engine decided per message that the output
/// lane needs and the report does not show: the `root` of the rule that
/// applies to each message, by position in `run_sorted`'s input.
pub struct Analyzed {
    pub report: Report<Raw, ConfigText, Gap>,
    pub roots: Vec<Option<String>>,
}

/// A row filter (profiles.md, "Row filters"): a group of `row.filters` and
/// a value of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub group: String,
    pub value: String,
}

/// The row an event goes to, and whether the fixed rule had a real choice.
type Target = Option<(usize, bool)>;

impl<'p> Engine<'p> {
    pub fn new(profile: &'p Profile, key: &str) -> Result<Self, EngineError> {
        let key_format = pattern::compile(&profile.key)
            .map_err(|e| EngineError::Pattern(format!("key: {e}")))?;
        if !key_format.is_match(key) {
            return Err(EngineError::Key);
        }
        Ok(Self {
            profile,
            key: key.to_string(),
            entity: profile
                .entity
                .as_ref()
                .map(|e| entity::Entity::new(e, key))
                .transpose()?,
            rules: profile
                .rules
                .iter()
                .enumerate()
                .map(|(i, r)| rule::Rule::new(i, r))
                .collect::<Result<_, _>>()?,
            expand: profile
                .expand
                .as_ref()
                .map(|e| {
                    pattern::compile(&e.pattern)
                        .map(|regex| (e.field.to_string(), regex))
                        .map_err(|err| EngineError::Pattern(format!("expand match: {err}")))
                })
                .transpose()?,
            filter: None,
        })
    }

    /// Only the rows whose filter group has the value, compared in its type,
    /// or has none; events no row took that name another value go too. It
    /// applies before trace, checks and expansion values.
    pub fn filtered(mut self, filter: Filter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Whether group values agree with the filter: equal, or no value.
    fn passes(&self, groups: &Groups) -> bool {
        let Some(filter) = &self.filter else {
            return true;
        };
        let group_type = self.profile.types.get(&filter.group);
        groups.get(&filter.group).is_none_or(|value| {
            identity::canonical(&value.text, group_type)
                == identity::canonical(&filter.value, group_type)
        })
    }

    /// The values to expand by: the expansion field of the messages the
    /// rows hold, each matching `match` whole (sources.md, "Expansion").
    /// Messages as for `run_sorted`, in the order and with the ids the
    /// final pass gets: at equal times the order decides which events
    /// join a row.
    pub fn expansion(&self, sorted: &[(InternalId, Message)]) -> Expansion {
        let Some((field, _)) = &self.expand else {
            return Expansion::default();
        };
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
        let inputs: Vec<Input> = messages.iter().map(|m| Input::new(m, None)).collect();
        let built = self.build(&messages, &ids, &inputs, &vec![false; messages.len()]);
        let mut values = std::collections::BTreeSet::new();
        let mut skipped = std::collections::BTreeSet::new();
        for row in &built.rows {
            for id in &row.messages {
                let message = messages[id.position()];
                match (self.expansion_value(message), message.field_text(field)) {
                    (Some(value), _) => {
                        values.insert(value);
                    }
                    (None, Some(other)) => {
                        skipped.insert(other);
                    }
                    (None, None) => {}
                }
            }
        }
        Expansion {
            values: values.into_iter().collect(),
            skipped: skipped.len(),
        }
    }

    /// A message's expansion value when it matches `match` whole.
    fn expansion_value(&self, message: &Message) -> Option<String> {
        let (field, regex) = self.expand.as_ref()?;
        let value = message.field_text(field)?;
        let whole = regex
            .find(&value)
            .is_some_and(|m| m.start() == 0 && m.end() == value.len());
        whole.then_some(value)
    }

    /// The report for messages in any order. They are sorted by time and
    /// internal id first, and positions in that order are their ids. Rules
    /// and mentions see the text after the Unicode step, cut to
    /// `MATCH_LIMIT`. Then four passes: rows, events, the plain mentions of
    /// rows, so an event logged before its row (clock skew) still finds it,
    /// and the events bound by expansion value, once the rows hold all
    /// their messages.
    pub fn run(&self, messages: Vec<Message>) -> Report<Raw, ConfigText, Gap> {
        let sorted = identify(messages);
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
        let inputs: Vec<Input> = messages.iter().map(|m| Input::new(m, None)).collect();
        let expanded = vec![false; messages.len()];
        self.analyze(messages, &ids, inputs, &expanded).report
    }

    /// Messages as `identify` gave them, in its order and with their ids,
    /// each with its decoded text and fields: the trees the app built once
    /// for both lanes. `expanded` marks the messages of an expansion fetch:
    /// they only join rows as `bind = "expand"` events, never create a row
    /// or a mention.
    pub fn run_sorted(
        &self,
        sorted: &[(InternalId, Message)],
        texts: Vec<Tree<NormText>>,
        fields: Vec<Tree<NormText>>,
        expanded: &[bool],
    ) -> Analyzed {
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
        let inputs: Vec<Input> = messages
            .iter()
            .zip(texts.into_iter().zip(fields))
            .map(|(m, trees)| Input::new(m, Some(trees)))
            .collect();
        self.analyze(messages, &ids, inputs, expanded)
    }

    /// `ids[i]` is the id of `messages[i]`: fields read from a message are
    /// named by it.
    fn analyze(
        &self,
        messages: Vec<&Message>,
        ids: &[InternalId],
        inputs: Vec<Input>,
        expanded: &[bool],
    ) -> Analyzed {
        let cut = inputs.iter().filter(|i| i.cut()).count();
        let Built {
            rows,
            unattached,
            roots,
        } = self.build(&messages, ids, &inputs, expanded);
        let columns = trace::columns(&rows, &self.profile.stages, &messages);
        let report = Report {
            header: Header {
                messages: messages.len(),
                cut,
            },
            findings: checks::findings(self.profile, &rows, &messages, &unattached),
            links: checks::links(self.profile, &rows),
            rows: rows
                .into_iter()
                .map(|row| {
                    let cells = columns
                        .iter()
                        .map(|service| trace::cell(&row, service, &messages))
                        .collect();
                    into_row(row, cells)
                })
                .collect(),
            columns: columns
                .into_iter()
                .map(|text| Raw {
                    text: text.into(),
                    origin: Origin::Service,
                })
                .collect(),
            unattached,
            services: service_counts(&messages),
        };
        Analyzed { report, roots }
    }

    fn build(
        &self,
        messages: &[&Message],
        ids: &[InternalId],
        inputs: &[Input],
        expanded: &[bool],
    ) -> Built {
        let scan = Scan {
            messages,
            matched: inputs
                .iter()
                .zip(ids)
                .map(|(input, id)| self.first_rule(input, *id))
                .collect(),
            mentions: inputs.iter().map(|input| self.mentioned(input)).collect(),
            expanded,
        };
        let mut bound = Bound {
            rows: Vec::new(),
            unattached: Vec::new(),
            classified: vec![false; messages.len()],
        };
        self.create_rows(&scan, &mut bound);
        let deferred = self.bind_events(&scan, &mut bound);
        self.bind_mentions(&scan, &mut bound);
        // After the mentions, which may carry a value alone; rows are
        // filtered after, so the filter never changes the candidates.
        self.bind_expansions(&scan, deferred, &mut bound);
        for row in &mut bound.rows {
            row.messages.sort();
            row.messages.dedup();
        }
        bound.rows.retain(|row| self.passes(&row.values));
        Built {
            rows: bound.rows,
            unattached: bound.unattached,
            roots: self.roots(&scan),
        }
    }

    /// The entities a message mentions, their values plain.
    fn mentioned(&self, input: &Input) -> Vec<Groups> {
        self.entity
            .as_ref()
            .map(|e| e.mentions(input.text()))
            .unwrap_or_default()
            .into_iter()
            .map(|mention| {
                mention
                    .into_iter()
                    .map(|(group, text)| (group, Value::plain(&text)))
                    .collect()
            })
            .collect()
    }

    /// Rows from origin messages, or from the first mention of each entity;
    /// a message of the expansion fetch makes none.
    fn create_rows(&self, scan: &Scan, bound: &mut Bound) {
        for (index, message) in scan.messages.iter().enumerate() {
            if scan.expanded[index] {
                continue;
            }
            let (created, stage): (Vec<&Groups>, &str) = match self.profile.row.create {
                Create::Origin => match &scan.matched[index] {
                    Some((rule, groups)) if self.rules[*rule].origin => (
                        vec![groups],
                        self.profile.rules[*rule]
                            .stage
                            .as_deref()
                            .unwrap_or(&message.service),
                    ),
                    _ => (Vec::new(), &message.service),
                },
                Create::Mention => (scan.mentions[index].iter().collect(), &message.service),
            };
            for values in created {
                let known = self.profile.row.create == Create::Mention
                    && bound.rows.iter().any(|r| self.same(&r.values, values));
                if self.complete(values) && !known {
                    bound.classified[index] = true;
                    bound.rows.push(RowState {
                        values: values.clone(),
                        start: message.time,
                        origin: ExternalId::from_position(index),
                        origin_stage: stage.to_string(),
                        messages: vec![ExternalId::from_position(index)],
                        events: Vec::new(),
                        stages: BTreeMap::new(),
                        certain: BTreeMap::from([(ExternalId::from_position(index), true)]),
                    });
                }
            }
        }
    }

    /// The events of rules on their rows. Expand events are only collected
    /// here, a message of the expansion fetch among them, and returned to be
    /// bound last; any other event of that fetch is dropped.
    fn bind_events(&self, scan: &Scan, bound: &mut Bound) -> Vec<usize> {
        let mut deferred = Vec::new();
        for (index, message) in scan.messages.iter().enumerate() {
            let Some((rule_index, groups)) = &scan.matched[index] else {
                continue;
            };
            let config = &self.profile.rules[*rule_index];
            let (Some(bind), Some(outcome)) = (config.bind, config.outcome) else {
                continue;
            };
            if bind == Bind::Expand {
                bound.classified[index] = true;
                deferred.push(index);
                continue;
            }
            if scan.expanded[index] {
                continue;
            }
            bound.classified[index] = true;
            let outcome = outcome_of(outcome);
            let targets: Vec<(Target, Groups)> = match bind {
                Bind::Expand => unreachable!("bound in the last pass"),
                Bind::Follows => vec![(follows(&bound.rows, message.time), groups.clone())],
                Bind::Group => vec![(
                    self.choose(&bound.rows, groups, outcome, message.time),
                    groups.clone(),
                )],
                Bind::Entity => self.entity_targets(
                    &scan.mentions[index],
                    groups,
                    outcome,
                    message.time,
                    &mut bound.rows,
                ),
            };
            self.place(
                &mut bound.rows,
                &mut bound.unattached,
                index,
                message,
                *rule_index,
                targets,
            );
        }
        deferred
    }

    /// One target per distinct entity a message mentions, each chosen after
    /// the backfill the one before made; with none, the event is
    /// unattached.
    fn entity_targets(
        &self,
        mentions: &[Groups],
        groups: &Groups,
        outcome: Outcome,
        time: Timestamp,
        rows: &mut [RowState],
    ) -> Vec<(Target, Groups)> {
        let mut targets = Vec::new();
        for mention in distinct(mentions) {
            let target = self.choose(rows, mention, outcome, time);
            if let Some((row, _)) = target {
                self.backfill(&mut rows[row], mention);
            }
            let mut event_groups = mention.clone();
            event_groups.extend(groups.clone());
            targets.push((target, event_groups));
        }
        if targets.is_empty() {
            targets.push((None, groups.clone()));
        }
        targets
    }

    /// A message no rule classified still belongs to the row it mentions,
    /// chosen as for a passed event: `-` in the trace means no log line.
    fn bind_mentions(&self, scan: &Scan, bound: &mut Bound) {
        for (index, message) in scan.messages.iter().enumerate() {
            if bound.classified[index] || scan.expanded[index] {
                continue;
            }
            for mention in distinct(&scan.mentions[index]) {
                if let Some((row, ambiguous)) =
                    self.choose(&bound.rows, mention, Outcome::Passed, message.time)
                {
                    bound.rows[row].bind(ExternalId::from_position(index), !ambiguous);
                }
            }
        }
    }

    /// Events bound by expansion value, now that rows hold all their
    /// messages. A value several rows carry, or one a row holds only
    /// through doubtful bindings, makes the event `(ambiguous)`.
    fn bind_expansions(&self, scan: &Scan, deferred: Vec<usize>, bound: &mut Bound) {
        let carriers = self.carriers(scan, &bound.rows);
        for index in deferred {
            let Some((rule_index, groups)) = &scan.matched[index] else {
                continue;
            };
            let target = self
                .expansion_value(scan.messages[index])
                .and_then(|value| carriers.get(&value))
                .map(|rows| (rows[0].0, rows.len() > 1 || !rows[0].1));
            let targets = vec![(target, groups.clone())];
            self.place(
                &mut bound.rows,
                &mut bound.unattached,
                index,
                scan.messages[index],
                *rule_index,
                targets,
            );
        }
    }

    /// The rows that carry each expansion value, each with whether it holds
    /// the value through a certain binding.
    fn carriers(&self, scan: &Scan, rows: &[RowState]) -> BTreeMap<String, Vec<(usize, bool)>> {
        let mut carriers: BTreeMap<String, Vec<(usize, bool)>> = BTreeMap::new();
        for (row_index, row) in rows.iter().enumerate() {
            let mut values: BTreeMap<String, bool> = BTreeMap::new();
            for (id, certain) in &row.certain {
                if let Some(value) = self.expansion_value(scan.messages[id.position()]) {
                    *values.entry(value).or_insert(false) |= certain;
                }
            }
            for (value, certain) in values {
                carriers
                    .entry(value)
                    .or_default()
                    .push((row_index, certain));
            }
        }
        carriers
    }

    /// The rule that applies names a message's JSON, also when its event
    /// found no row. A message of the expansion fetch takes only an
    /// expansion rule; when its first match is another, none applies
    /// and the service's root names it.
    fn roots(&self, scan: &Scan) -> Vec<Option<String>> {
        scan.matched
            .iter()
            .zip(scan.expanded)
            .map(|(matched, &expanded)| {
                let (rule, _) = matched.as_ref()?;
                let config = &self.profile.rules[*rule];
                if expanded && config.bind != Some(Bind::Expand) {
                    return None;
                }
                config.root.clone()
            })
            .collect()
    }

    /// The events of a rule's message on their targets: a row, or the
    /// unattached list.
    fn place(
        &self,
        rows: &mut [RowState],
        unattached: &mut Vec<Event<Raw, ConfigText>>,
        index: usize,
        message: &Message,
        rule_index: usize,
        targets: Vec<(Target, Groups)>,
    ) {
        let config = &self.profile.rules[rule_index];
        let Some(outcome) = config.outcome else {
            return;
        };
        let outcome = outcome_of(outcome);
        for (target, event_groups) in targets {
            for item in self.rules[rule_index].items(&event_groups) {
                let event = Event {
                    message: ExternalId::from_position(index),
                    outcome,
                    label: self.label(config, &item),
                    tag: config.tag.clone(),
                    ambiguous: target.is_some_and(|(_, ambiguous)| ambiguous),
                };
                match target {
                    Some((row, ambiguous)) => {
                        let stage = config
                            .stage
                            .clone()
                            .unwrap_or_else(|| message.service.to_string());
                        rows[row].stages.insert(event.message, stage);
                        rows[row].bind(event.message, !ambiguous);
                        rows[row].events.push(event);
                    }
                    None if self.passes(&event_groups) => unattached.push(event),
                    None => {}
                }
            }
        }
    }

    /// The first rule that applies decides what the message is.
    fn first_rule(&self, input: &Input, message: InternalId) -> Option<(usize, Groups)> {
        self.rules
            .iter()
            .enumerate()
            .find_map(|(i, r)| r.groups(input, message).map(|g| (i, g)))
    }

    /// The fixed rule among rows of the same entity: a rejection goes to the
    /// last row started at or before it, anything else to the first row.
    /// Ambiguous whenever more than one row was a candidate.
    fn choose(
        &self,
        rows: &[RowState],
        groups: &Groups,
        outcome: Outcome,
        time: Timestamp,
    ) -> Target {
        let candidates: Vec<usize> = (0..rows.len())
            .filter(|&i| self.same(&rows[i].values, groups))
            .collect();
        let first = *candidates.first()?;
        let chosen = match outcome {
            Outcome::Rejected => candidates
                .iter()
                .rev()
                .copied()
                .find(|&i| rows[i].start <= time)
                .unwrap_or(first),
            Outcome::Passed | Outcome::Note => first,
        };
        Some((chosen, candidates.len() > 1))
    }

    /// Missing `row.backfill` values taken from an entity mention bound to it.
    fn backfill(&self, row: &mut RowState, mention: &Groups) {
        for group in &self.profile.row.backfill {
            if !row.values.contains_key(group)
                && let Some(value) = mention.get(group)
            {
                row.values.insert(group.clone(), value.clone());
            }
        }
    }

    fn label(&self, rule: &profile::Rule, groups: &Groups) -> Vec<Part<Raw, ConfigText>> {
        let Some(template) = &rule.label else {
            return Vec::new();
        };
        template::parts(template)
            .into_iter()
            .filter_map(|part| match part {
                template::Part::Text(text) => Some(Part::Text(text)),
                template::Part::Name(name) if name == "key" => Some(Part::Value(Raw {
                    text: self.key.as_str().into(),
                    origin: Origin::Key,
                })),
                template::Part::Name(name) => {
                    groups.get(&name).map(|value| Part::Value(value.raw(&name)))
                }
            })
            .collect()
    }

    /// Every group of `row.required` has a value.
    fn complete(&self, groups: &Groups) -> bool {
        self.profile
            .row
            .required
            .iter()
            .all(|g| groups.contains_key(g))
    }

    fn same(&self, a: &Groups, b: &Groups) -> bool {
        identity::same(a, b, &self.profile.row.identity, &self.profile.types)
    }
}

fn distinct(mentions: &[Groups]) -> Vec<&Groups> {
    let mut seen: Vec<&Groups> = Vec::new();
    for mention in mentions {
        if !seen.contains(&mention) {
            seen.push(mention);
        }
    }
    seen
}

/// The last row started at or before the event. Ambiguous on a tie in time:
/// the row started together with the event, or together with the row before
/// it, and the order of equal times says nothing about causality.
fn follows(rows: &[RowState], time: Timestamp) -> Target {
    let chosen = rows.iter().rposition(|r| r.start <= time)?;
    let tie =
        rows[chosen].start == time || (chosen > 0 && rows[chosen - 1].start == rows[chosen].start);
    Some((chosen, tie))
}

fn outcome_of(outcome: profile::Outcome) -> Outcome {
    match outcome {
        profile::Outcome::Passed => Outcome::Passed,
        profile::Outcome::Rejected => Outcome::Rejected,
        profile::Outcome::Note => Outcome::Note,
    }
}

fn into_row(state: RowState, cells: Vec<urdr_model::report::Cell>) -> Row<Raw, ConfigText> {
    let RowState {
        values,
        start,
        origin: _,
        origin_stage: _,
        messages,
        events,
        stages: _,
        certain: _,
    } = state;
    Row {
        values: values
            .into_iter()
            .map(|(group, value)| {
                let raw = value.raw(&group);
                (group, raw)
            })
            .collect(),
        start,
        messages,
        events,
        cells,
    }
}

/// Most messages first; ties by name, so the order never depends on input.
fn service_counts(messages: &[&Message]) -> Vec<ServiceCount<Raw>> {
    let mut services: BTreeMap<&str, usize> = BTreeMap::new();
    for message in messages {
        *services.entry(&message.service).or_default() += 1;
    }
    let mut counts: Vec<(&str, usize)> = services.into_iter().collect();
    counts.sort_by(|(a, n), (b, m)| m.cmp(n).then(a.cmp(b)));
    counts
        .into_iter()
        .map(|(service, messages)| ServiceCount {
            service: Raw {
                text: service.into(),
                origin: Origin::Service,
            },
            messages,
        })
        .collect()
}

#[cfg(test)]
mod tests;
