//! Waiting for something to become true, without guessing how long it
//! takes.

use std::thread::sleep;
use std::time::{Duration, Instant};

/// Ask `check` every half second until it has an answer, and return
/// that. After `limit` this panics with what was missing the last time,
/// followed by `logs`.
#[track_caller]
pub fn eventually<T>(
    limit: Duration,
    logs: impl Fn() -> String,
    mut check: impl FnMut() -> Result<T, String>,
) -> T {
    let deadline = Instant::now() + limit;
    loop {
        match check() {
            Ok(answer) => return answer,
            Err(missing) if Instant::now() >= deadline => {
                panic!("after {limit:?}: {missing}\n{}", logs())
            }
            Err(_) => sleep(Duration::from_millis(500)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_that_comes_later_is_waited_for() {
        let mut asked = 0;
        let answer = eventually(Duration::from_secs(60), String::new, || {
            asked += 1;
            (asked == 2).then_some(asked).ok_or("not yet".to_owned())
        });
        assert_eq!(answer, 2);
    }

    #[test]
    #[should_panic(expected = "after 0ns: no luck\nthe log")]
    fn giving_up_says_what_was_missing_and_shows_the_log() {
        eventually(
            Duration::ZERO,
            || "the log".to_owned(),
            || Err::<(), _>("no luck".to_owned()),
        );
    }
}
