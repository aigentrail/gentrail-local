use super::priorities::{Choice, Field, Picker, Purpose};
use super::*;
use crate::{analysis::Goal, history::History, preferences};
use rusqlite::OptionalExtension;

const ERROR: &str = "Could not load or save local settings.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Profile {
    pub work: Vec<preferences::Work>,
    pub goals: Vec<Goal>,
    pub agent: Option<fix::Agent>,
    pub presidio: crate::presidio::Settings,
    pub protection: crate::protection::Mode,
}

impl Profile {
    pub fn load(history: &History) -> Result<Option<Self>, String> {
        let work = preferences::load_work(history)?;
        let goals = preferences::load(history)?;
        let db = &history.connection;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_setup (
                id INTEGER PRIMARY KEY CHECK(id=1), context INTEGER, agent TEXT
            );
            CREATE TABLE IF NOT EXISTS local_review_consent (
                id INTEGER PRIMARY KEY CHECK(id=1)
            )",
        )
        .map_err(|_| ERROR)?;
        // Older setup choices could be auto-selected from recent sessions.
        // Only choices saved after the provider disclosure authorize review.
        let row: Option<Option<String>> = db
            .query_row("SELECT CASE WHEN EXISTS(SELECT 1 FROM local_review_consent WHERE id=1) THEN agent END FROM local_setup WHERE id=1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|_| ERROR)?;
        let Some(agent) = row else {
            return Ok(goals.map(|goals| Self {
                goals,
                work,
                ..Self::default()
            }));
        };
        Ok(Some(Self {
            work,
            goals: goals.unwrap_or_default(),
            presidio: crate::presidio::Settings::load(db)?,
            protection: crate::protection::Mode::Off,
            agent: agent
                .as_deref()
                .and_then(|name| fix::Agent::parse(name).ok()),
        }))
    }

    pub fn save(&self, home: &std::path::Path) -> Result<(), String> {
        self.save_with_protection(home, false)
    }

    pub fn save_with_protection(
        &self,
        home: &std::path::Path,
        write_protection: bool,
    ) -> Result<(), String> {
        let save_db = || {
            let mut history = History::open(home)?;
            let tx = history.connection.transaction().map_err(|_| ERROR)?;
            self.presidio.save(&tx)?;
            preferences::save_work(&tx, &self.work)?;
            preferences::save_goals(&tx, &self.goals)?;
            tx.execute(
                "INSERT INTO local_setup(id,agent) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET agent=excluded.agent",
                [self.agent.map(fix::Agent::name)],
            )
            .map_err(|_| ERROR)?;
            if self.agent.is_some() {
                tx.execute(
                    "INSERT OR IGNORE INTO local_review_consent(id) VALUES(1)",
                    [],
                )
                .map_err(|_| ERROR)?;
            } else {
                tx.execute("DELETE FROM local_review_consent", [])
                    .map_err(|_| ERROR)?;
            }
            tx.commit().map_err(|_| ERROR.into())
        };
        if write_protection {
            crate::protection::save(home, self.protection, save_db)
        } else {
            save_db()
        }
    }
}

#[derive(Clone)]
pub(super) enum Protection {
    Keep,
    Block(Vec<crate::hooks::Agent>),
    Ask(crate::hooks::Agent),
    Session(crate::hooks::Agent, crate::protection::Mode),
}

impl Protection {
    fn choices(agents: Vec<crate::hooks::Agent>) -> Vec<Self> {
        let mut choices = vec![Self::Keep];
        if agents.len() > 1 {
            choices.push(Self::Block(agents.clone()));
        }
        for &agent in &agents {
            choices.push(Self::Block(vec![agent]));
        }
        if agents.contains(&crate::hooks::Agent::Pi) {
            use crate::protection::Mode;
            choices.extend(
                [Mode::Warn, Mode::Redact, Mode::Tokenize]
                    .map(|mode| Self::Session(crate::hooks::Agent::Pi, mode)),
            );
        }
        if agents.contains(&crate::hooks::Agent::Omp) {
            choices.push(Self::Session(
                crate::hooks::Agent::Omp,
                crate::protection::Mode::Tokenize,
            ));
        }
        choices.extend(
            agents
                .into_iter()
                .filter(|agent| *agent != crate::hooks::Agent::Codex)
                .map(Self::Ask),
        );
        choices
    }
    fn label(&self) -> String {
        match self {
            Self::Keep => "No changes".into(),
            Self::Ask(agent) => match agent {
                crate::hooks::Agent::Pi | crate::hooks::Agent::Omp => {
                    format!("{}: ask before sharing", agent.label())
                }
                _ => format!("{}: ask on tool calls, block other matches", agent.label()),
            },
            Self::Block(agents) if agents.len() == 1 => format!("Block in {}", agents[0].label()),
            Self::Block(agents) => format!("Block in all {} listed agents", agents.len()),
            Self::Session(agent, mode) => format!("{} only: {}", agent.label(), mode.label()),
        }
    }
    pub fn save(&self, profile: &Profile, configuration: &Configuration) -> Result<(), String> {
        let save = || profile.save(&configuration.home);
        match self {
            Self::Keep => save(),
            Self::Ask(agent) => crate::guard::ask(*agent, configuration.hook_home(), save),
            Self::Block(agents) => {
                crate::guard::enable_missing(agents, configuration.hook_home(), save)
            }
            Self::Session(agent, mode) => crate::protection::set_mode(
                *agent,
                &configuration.home,
                configuration.use_agent_dirs,
                *mode,
                save,
            ),
        }
    }
}

pub(super) struct Setup {
    step: Field,
    profile: Profile,
    picker: Picker,
    installed: Vec<fix::Agent>,
    choices: Vec<Protection>,
    custom_goals: bool,
}
pub(super) enum Outcome {
    Stay,
    Finish(Profile, Action, Protection),
}
impl Setup {
    pub fn detect(configuration: &Configuration) -> Self {
        use crate::hooks::{Action, Agent, State};
        let reviewers = fix::reviewers().into_iter().map(|a| a.agent).collect();
        // Hook eligibility depends on installed CLIs, not AI review credentials.
        let available = fix::native_agents()
            .into_iter()
            .map(|installed| match installed.agent {
                fix::Agent::Claude => Agent::Claude,
                fix::Agent::Codex => Agent::Codex,
                fix::Agent::Pi => Agent::Pi,
                fix::Agent::Omp => Agent::Omp,
                fix::Agent::Agy => Agent::Agy,
            })
            .filter(|&agent| {
                matches!(
                    crate::guard::configure(agent, Action::Status, configuration.hook_home()),
                    Ok(State::Absent)
                )
            })
            .collect();
        Self::new(reviewers, available)
    }
    pub fn new(installed: Vec<fix::Agent>, agents: Vec<crate::hooks::Agent>) -> Self {
        let profile = Profile::default();
        Self {
            step: Field::Work,
            picker: Picker::new(Field::Work, &profile, Purpose::Setup, &installed),
            profile,
            installed,
            choices: Protection::choices(agents),
            custom_goals: false,
        }
    }
    fn suggested_goals(&self) -> Vec<Goal> {
        let goals: Vec<_> = preferences::GOALS
            .into_iter()
            .filter(|goal| {
                self.profile
                    .work
                    .iter()
                    .any(|work| work.goals().contains(goal))
            })
            .collect();
        if goals.is_empty() {
            vec![Goal::Automation, Goal::Reliability]
        } else {
            goals
        }
    }
    pub fn event(&mut self, event: &Event) -> Outcome {
        let Some(choice) = self.picker.event(event) else {
            return Outcome::Stay;
        };
        self.picker.apply(&mut self.profile);
        self.step = match (self.step, choice) {
            (Field::Work, Choice::Cancel) => {
                return Outcome::Finish(Profile::default(), Action::Continue, Protection::Keep);
            }
            (Field::Work, _) => {
                if !self.custom_goals {
                    self.profile.goals = self.suggested_goals();
                }
                Field::Priorities
            }
            (Field::Priorities, choice) => {
                self.custom_goals = self.profile.goals != self.suggested_goals();
                if matches!(choice, Choice::Cancel) {
                    Field::Work
                } else {
                    Field::Analysis
                }
            }
            (Field::Analysis, Choice::Cancel) => Field::Priorities,
            (Field::Analysis, _) => Field::Protection,
            (Field::Protection, Choice::Cancel) => Field::Analysis,
            (Field::Protection, choice @ (Choice::Save | Choice::Later)) => {
                let action = if matches!(choice, Choice::Save) {
                    Action::Rescan
                } else {
                    Action::Continue
                };
                return Outcome::Finish(
                    self.profile.clone(),
                    action,
                    self.choices[self.picker.selected_index()].clone(),
                );
            }
        };
        self.picker = Picker::new(self.step, &self.profile, Purpose::Setup, &self.installed);
        if self.step == Field::Protection {
            self.picker
                .set_protection_choices(self.choices.iter().map(Protection::label).collect());
        }
        Outcome::Stay
    }
    pub fn draw(&mut self, palette: &Palette, frame: &mut Frame, body: Rect, footer: Rect) {
        self.picker.draw_page(palette, frame, body, footer);
    }
}
