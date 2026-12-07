//! What `b4 apply` is asked to change, as read from JSON.
//!
//! ```json
//! {
//!   "categories": [
//!     {"op": "create", "name": "Freizeit:Bücher", "rules": "thalia hugendubel"},
//!     {"op": "set_rules", "name": "Lebensmittel", "rules": "rewe edeka"},
//!     {"op": "rename", "from": "Haushaltswaren", "to": "Haushalt:Waren"},
//!     {"op": "delete", "name": "Alt"}
//!   ],
//!   "bookings": [
//!     {"account": 757073100, "id": 784879123, "category": "Lebensmittel"},
//!     {"account": 757073100, "id": 784879200, "notes": "Bestellung 302-…",
//!      "split": [{"amount": "-52.17", "category": "Haushalt", "notes": "Titel"},
//!                {"amount": "-32.20", "category": "Freizeit"}]}
//!   ]
//! }
//! ```
//!
//! Category changes are applied first, in the order given; then the
//! bookings. A `rename` onto a category that exists merges the two. For a
//! booking, a field that is absent stays as it is and `null` clears it.
//! Amounts are texts, signed as in `b4 bookings`: negative when money
//! leaves the account.

use std::str::FromStr;

use rust_decimal::Decimal;
use serde::{Deserialize, Deserializer};

/// Everything one `b4 apply` changes.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSet {
    /// Changes to the category catalogue, in order.
    #[serde(default)]
    pub categories: Vec<CategoryChange>,
    /// Changes to bookings.
    #[serde(default)]
    pub bookings: Vec<BookingChange>,
}

/// One change to the category catalogue.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CategoryChange {
    /// A new category.
    Create {
        name: String,
        #[serde(default)]
        rules: Option<String>,
    },
    /// New keyword rules for a category; `null` removes them.
    SetRules { name: String, rules: Option<String> },
    /// A new name for a category and its subcategories, in the catalogue
    /// and in every record that names them. Merges into `to` if it exists.
    Rename { from: String, to: String },
    /// Remove a category that nothing names any more.
    Delete { name: String },
}

/// Changes to one booking.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookingChange {
    /// `account_id` of the booking.
    pub account: i32,
    /// `id` of the booking.
    pub id: i32,
    /// New category; `null` clears it.
    #[serde(default, deserialize_with = "present")]
    pub category: Option<Option<String>>,
    /// New note; `null` clears it.
    #[serde(default, deserialize_with = "present")]
    pub notes: Option<Option<String>>,
    /// Divide the booking into these parts (04 §6.4). Their amounts must add
    /// up to the booking's.
    #[serde(default)]
    pub split: Option<Vec<Part>>,
}

/// One part of a divided booking.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    /// Signed amount, as a text such as `"-12.34"`.
    #[serde(deserialize_with = "amount")]
    pub amount: Decimal,
    pub category: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Tells an absent field (`None`, by `default`) from `null` (`Some(None)`).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// An amount given as text, exactly: a JSON number would go through a float.
fn amount<'de, D: Deserializer<'de>>(d: D) -> Result<Decimal, D::Error> {
    let text = String::deserialize(d)?;
    Decimal::from_str(text.trim())
        .map_err(|_| serde::de::Error::custom(format!("not an amount: {text:?}")))
}
