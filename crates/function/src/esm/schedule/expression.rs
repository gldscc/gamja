//! Parsing and calendar evaluation of AWS cron and rate schedules.

use jiff::{
    Timestamp,
    civil::Date,
    tz::{AmbiguousOffset, TimeZone},
};

pub(super) const MINUTE_MS: u64 = 60_000;
const FIRST_YEAR: u16 = 1970;
const LAST_YEAR: u16 = 2199;

#[derive(Debug)]
pub(super) enum ScheduleExpression {
    Rate(u64),
    Cron(Box<Cron>),
}

impl ScheduleExpression {
    pub(super) fn parse(raw: &str) -> Result<Self, String> {
        if let Some(body) = raw.strip_prefix("rate(").and_then(|v| v.strip_suffix(')')) {
            let tokens: Vec<_> = body.split_ascii_whitespace().collect();
            let [count, unit] = tokens.as_slice() else {
                return Err("rate requires a count and unit".into());
            };
            if !count.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("rate count must be a positive integer".into());
            }
            let count: u64 = count
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("rate count must be a positive integer")?;
            let minutes = match (*unit, count) {
                ("minute", 1) | ("minutes", 2..) => 1,
                ("hour", 1) | ("hours", 2..) => 60,
                ("day", 1) | ("days", 2..) => 1440,
                _ => {
                    return Err(
                        "rate unit must be minute(s), hour(s), or day(s), matching the count"
                            .into(),
                    );
                }
            };
            return count
                .checked_mul(minutes * MINUTE_MS)
                .map(Self::Rate)
                .ok_or_else(|| "rate count overflows milliseconds".into());
        }
        let body = raw
            .strip_prefix("cron(")
            .and_then(|v| v.strip_suffix(')'))
            .ok_or("expected cron(...) or rate(...)")?;
        Ok(Self::Cron(Box::new(Cron::parse(body)?)))
    }

    pub(super) fn latest_slot(
        &self,
        zone: &TimeZone,
        start: u64,
        after: u64,
        now: u64,
    ) -> Option<u64> {
        if now <= after.max(start) {
            return None;
        }
        match self {
            Self::Rate(interval) => {
                let slot = now - (now - start) % interval;
                (slot > after.max(start)).then_some(slot)
            }
            Self::Cron(cron) => cron.latest_slot(zone, after.max(start), now),
        }
    }
}

const MONTHS: &[&str] = &[
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const WEEKDAYS: &[&str] = &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

#[derive(Debug)]
pub(super) struct Cron {
    minutes: Vec<u16>,
    hours: Vec<u16>,
    months: Vec<u16>,
    years: Vec<u16>,
    day: DayRule,
}

#[derive(Debug)]
enum DayRule {
    Days(Vec<u16>),
    LastDay(u16),
    WeekdayNear(u16),
    LastWeekday,
    Weekdays(Vec<u16>),
    LastOccurrence(u16),
    Occurrence(u16, u16),
}

impl Cron {
    fn parse(body: &str) -> Result<Self, String> {
        let fields: Vec<_> = body.split_ascii_whitespace().collect();
        let [minute, hour, dom, month, dow, year] = fields.as_slice() else {
            return Err(
                "cron requires six fields (minute hour day-of-month month day-of-week year)".into(),
            );
        };
        let day = match (*dom, *dow) {
            ("?", "?") => {
                return Err(
                    "cron day-of-month and day-of-week must use ? in exactly one field".into(),
                );
            }
            ("?", dow) => DayRule::week(dow).map_err(|e| format!("cron day-of-week: {e}"))?,
            (dom, "?") => DayRule::month(dom).map_err(|e| format!("cron day-of-month: {e}"))?,
            _ => {
                return Err(
                    "cron day-of-month and day-of-week must use ? in exactly one field".into(),
                );
            }
        };
        Ok(Self {
            minutes: field(minute, 0, 59, &[]).map_err(|e| format!("cron minute: {e}"))?,
            hours: field(hour, 0, 23, &[]).map_err(|e| format!("cron hour: {e}"))?,
            months: field(month, 1, 12, MONTHS).map_err(|e| format!("cron month: {e}"))?,
            years: field(year, FIRST_YEAR, LAST_YEAR, &[])
                .map_err(|e| format!("cron year: {e}"))?,
            day,
        })
    }

    fn latest_slot(&self, zone: &TimeZone, after: u64, now: u64) -> Option<u64> {
        let high = timestamp(now)?;
        let low = timestamp(after)?;
        let high_local = high.to_zoned(zone.clone()).datetime();
        let in_second_fold = zone
            .to_ambiguous_timestamp(high_local)
            .earlier()
            .is_ok_and(|first| first < high);
        let mut date = high_local.date();
        let first_date = low.to_zoned(zone.clone()).date();
        if date.year() > LAST_YEAR as i16 {
            date = Date::new(LAST_YEAR as i16, 12, 31).ok()?;
        }
        while date >= first_date && date.year() >= FIRST_YEAR as i16 {
            if self.years.contains(&(date.year() as u16))
                && self.months.contains(&(date.month() as u16))
                && self.day.matches(date)
            {
                for &hour in self.hours.iter().rev() {
                    for &minute in self.minutes.iter().rev() {
                        let local = date.at(hour as i8, minute as i8, 0, 0);
                        if local > high_local && !in_second_fold {
                            continue;
                        }
                        let slot = zone.to_ambiguous_timestamp(local);
                        if matches!(slot.offset(), AmbiguousOffset::Gap { .. }) {
                            continue;
                        }
                        let slot = slot.earlier().ok()?;
                        if slot <= low {
                            return None;
                        }
                        if slot <= high {
                            return u64::try_from(slot.as_millisecond()).ok();
                        }
                    }
                }
            }
            date = date.yesterday().ok()?;
        }
        None
    }
}

fn timestamp(ms: u64) -> Option<Timestamp> {
    Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()
}

impl DayRule {
    fn month(raw: &str) -> Result<Self, String> {
        if raw.eq_ignore_ascii_case("L") {
            return Ok(Self::LastDay(0));
        }
        if raw.eq_ignore_ascii_case("LW") {
            return Ok(Self::LastWeekday);
        }
        let raw = raw.to_ascii_uppercase();
        if let Some(offset) = raw.strip_prefix("L-") {
            return value(offset, 1, 30, &[]).map(Self::LastDay);
        }
        if let Some(day) = raw.strip_suffix('W') {
            return value(day, 1, 31, &[]).map(Self::WeekdayNear);
        }
        field(&raw, 1, 31, &[]).map(Self::Days)
    }

    fn week(raw: &str) -> Result<Self, String> {
        let raw = raw.to_ascii_uppercase();
        if let Some((day, nth)) = raw.split_once('#') {
            return Ok(Self::Occurrence(
                value(day, 1, 7, WEEKDAYS)?,
                value(nth, 1, 5, &[])?,
            ));
        }
        if raw == "L" {
            return Ok(Self::Weekdays(vec![7]));
        }
        if let Some(day) = raw.strip_suffix('L') {
            return value(day, 1, 7, WEEKDAYS).map(Self::LastOccurrence);
        }
        field(&raw, 1, 7, WEEKDAYS).map(Self::Weekdays)
    }

    fn matches(&self, date: Date) -> bool {
        let day = date.day() as u16;
        let last = date.days_in_month() as u16;
        let weekday = weekday(date);
        match *self {
            Self::Days(ref days) => days.contains(&day),
            Self::LastDay(offset) => day + offset == last,
            Self::WeekdayNear(target) if target <= last => {
                let Ok(target_date) = Date::new(date.year(), date.month(), target as i8) else {
                    return false;
                };
                day == match self::weekday(target_date) {
                    7 if target == 1 => target + 2,
                    7 => target - 1,
                    1 if target == last => target - 2,
                    1 => target + 1,
                    _ => target,
                }
            }
            Self::WeekdayNear(_) => false,
            Self::LastWeekday => {
                (2..=6).contains(&weekday) && (day == last || (weekday == 6 && last - day <= 2))
            }
            Self::Weekdays(ref days) => days.contains(&weekday),
            Self::LastOccurrence(wanted) => weekday == wanted && day + 7 > last,
            Self::Occurrence(wanted, nth) => weekday == wanted && (day - 1) / 7 + 1 == nth,
        }
    }
}

fn weekday(date: Date) -> u16 {
    u16::from(date.weekday().to_monday_one_offset() as u8) % 7 + 1
}

fn value(raw: &str, min: u16, max: u16, names: &[&str]) -> Result<u16, String> {
    let parsed = if raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse().ok()
    } else {
        names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(raw))
            .map(|idx| idx as u16 + min)
    };
    parsed
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| format!("'{raw}' must be within {min}..={max}"))
}

fn field(raw: &str, min: u16, max: u16, names: &[&str]) -> Result<Vec<u16>, String> {
    let mut result = Vec::new();
    for part in raw.split(',') {
        let (base, step) = match part.split_once('/') {
            Some((base, step)) => (base, value(step, 1, max - min + 1, &[])?),
            None => (part, 1),
        };
        let (first, last) = if base == "*" {
            (min, max)
        } else if let Some((start, end)) = base.split_once('-') {
            (value(start, min, max, names)?, value(end, min, max, names)?)
        } else {
            let first = value(base, min, max, names)?;
            (first, if part.contains('/') { max } else { first })
        };
        if first > last && max != 23 {
            return Err(format!("range '{base}' runs backwards"));
        }
        // AWS permits hour ranges across midnight (for example 20-2).
        let length = if first <= last {
            last - first + 1
        } else {
            max - first + last - min + 2
        };
        result.extend(
            (0..length)
                .step_by(usize::from(step))
                .map(|i| min + (first - min + i) % (max - min + 1)),
        );
    }
    result.sort_unstable();
    result.dedup();
    Ok(result)
}
