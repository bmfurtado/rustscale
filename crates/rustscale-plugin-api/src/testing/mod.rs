//! Conformance suites for plugin implementations, behind the `testing`
//! feature: what every implementation of a trait must do.
//!
//! A plugin crate has the suite of its trait run with one line in its
//! tests, such as [`store_tests!`](crate::store_tests), and gets the cases
//! added later by itself.
//!
//! A case is a `pub async fn` in the module of its trait, named in the
//! macro there. A test in this module fails for one that is not named.

pub mod auth;
pub mod store;

/// One test for each named case of a suite, for the macros of the suites.
/// Each gets a plugin of its own, made by the expression.
#[doc(hidden)]
#[macro_export]
macro_rules! plugin_tests {
    ($suite:ident: $plugin:path = $new:expr; $($case:ident,)+) => {
        $(
            #[test]
            fn $case() {
                $crate::testing::run(async {
                    let plugin: ::std::sync::Arc<dyn $plugin> = $new;
                    $crate::testing::$suite::$case(plugin).await;
                });
            }
        )+
    };
}

/// Runs a case on a runtime with several threads, as the server has. A
/// plugin crate needs no async runtime of its own for it.
#[doc(hidden)]
pub fn run(case: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("starting a runtime for the test")
        .block_on(case);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// The cases `source` defines, and those its macro makes tests from.
    fn cases(source: &str) -> [BTreeSet<&str>; 2] {
        let defined = source
            .lines()
            .filter_map(|line| line.strip_prefix("pub async fn ")?.split('(').next())
            .collect();
        let listed = source
            .lines()
            .skip_while(|line| !line.starts_with("macro_rules!"))
            .take_while(|line| *line != "}")
            .filter_map(|line| line.trim().strip_suffix(','))
            .collect();
        [defined, listed]
    }

    /// A case nobody runs proves nothing, so every one has to be in the
    /// list its suite's macro makes tests from.
    #[test]
    fn every_case_is_in_the_list_of_its_suite() {
        let [defined, listed] = cases(include_str!("store.rs"));
        assert!(!defined.is_empty());
        assert_eq!(defined, listed);
    }
}
