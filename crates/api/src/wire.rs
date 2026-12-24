// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How a type travels: its checks and its description, and the macros that
//! declare the API's types so that every one has both.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::limits::MAX_NUMBER;

/// A type that travels in a request or an answer.
pub trait Wire {
    /// Whether a field of this type may be left out.
    const OPTIONAL: bool = false;
    /// Whether this stands for no body at all.
    const NOTHING: bool = false;

    /// The type's JSON Schema; a named type adds itself to `types` and
    /// returns a reference.
    fn schema(types: &mut Types) -> Value;

    /// Whether the value may stand in a request.
    ///
    /// # Errors
    ///
    /// An unknown value, or a number JSON cannot carry exactly.
    fn check(&self) -> Result<(), Unfit> {
        Ok(())
    }

    /// Whether the field is left out when written.
    fn absent(&self) -> bool {
        false
    }
}

/// Why a value may not stand in a request. It repeats nothing it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// A value this version does not know.
    Unknown,
    /// A number above [`MAX_NUMBER`].
    TooLarge,
}

impl fmt::Display for Unfit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "a value this version does not know",
            Self::TooLarge => "a number that is too large",
        })
    }
}

impl std::error::Error for Unfit {}

/// The named types a description refers to.
#[derive(Clone, Debug, Default)]
pub struct Types(BTreeMap<String, Value>);

impl Types {
    /// A reference to `name`, whose schema `build` gives the first time.
    pub fn named(&mut self, name: &str, build: impl FnOnce(&mut Self) -> Value) -> Value {
        if !self.0.contains_key(name) {
            // Holds the place, so that a type that contains itself ends.
            self.0.insert(name.to_owned(), Value::Null);
            let schema = build(self);
            self.0.insert(name.to_owned(), schema);
        }
        json!({ "$ref": format!("#/components/schemas/{name}") })
    }

    /// Every named type and its schema.
    #[must_use]
    pub fn into_map(self) -> Map<String, Value> {
        self.0.into_iter().collect()
    }
}

/// One field of an object's schema.
pub(crate) struct Field {
    pub(crate) name: &'static str,
    pub(crate) doc: &'static str,
    pub(crate) optional: bool,
    pub(crate) schema: Value,
}

/// An object's schema. A request's is closed: it takes no other field.
pub(crate) fn object(doc: &str, closed: bool, fields: Vec<Field>) -> Value {
    let mut required = Vec::new();
    let mut properties = Map::new();
    for field in fields {
        // A raw identifier (`r#ref`) travels without its prefix.
        let name = field.name.trim_start_matches("r#");
        if !field.optional {
            required.push(name);
        }
        let mut schema = field.schema;
        if let Some(schema) = schema.as_object_mut() {
            schema.insert("description".to_owned(), field.doc.trim().into());
        }
        properties.insert(name.to_owned(), schema);
    }
    let mut schema = json!({
        "type": "object",
        "description": doc.trim(),
        "properties": properties,
        "required": required,
    });
    if closed && let Some(schema) = schema.as_object_mut() {
        schema.insert("additionalProperties".to_owned(), false.into());
    }
    schema
}

/// Declares enums that travel as a word. A word this version does not know
/// reads as `Other`, which a request refuses.
macro_rules! words {
    ($(
        $(#[doc = $doc:expr])*
        pub enum $name:ident {
            $($(#[doc = $variant_doc:expr])* $variant:ident = $word:literal,)+
        }
    )+) => {$(
        $(#[doc = $doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[doc = $variant_doc])* $variant,)+
            /// A value this version does not know.
            Other,
        }

        impl $name {
            /// Every value this version knows.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The word it travels as.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)+
                    Self::Other => "other",
                }
            }

            /// Reads a word; one this version does not know is `Other`.
            #[must_use]
            pub fn from_word(word: &str) -> Self {
                match word {
                    $($word => Self::$variant,)+
                    _ => Self::Other,
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $crate::wire::read_word(d, Self::from_word)
            }
        }

        impl $crate::wire::Wire for $name {
            fn schema(types: &mut $crate::wire::Types) -> ::serde_json::Value {
                types.named(stringify!($name), |_| ::serde_json::json!({
                    "type": "string",
                    "description": concat!($($doc),*).trim(),
                    "enum": [$($word),+],
                }))
            }

            fn check(&self) -> Result<(), $crate::wire::Unfit> {
                match self {
                    Self::Other => Err($crate::wire::Unfit::Unknown),
                    _ => Ok(()),
                }
            }
        }
    )+};
}

/// Reads a string and turns it into a value.
pub(crate) fn read_word<'de, D, T>(d: D, read: impl Fn(&str) -> T) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Word<F>(F);
    impl<T, F: Fn(&str) -> T> serde::de::Visitor<'_> for Word<F> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }
        fn visit_str<E>(self, word: &str) -> Result<T, E> {
            Ok((self.0)(word))
        }
    }
    d.deserialize_str(Word(read))
}

/// `Wire` for a struct declared by `answers!` or `requests!`.
macro_rules! wire_struct {
    ($name:ident, $closed:literal, [$($doc:expr),*],
     { $([$($field_doc:expr),*] $field:ident: $type:ty,)* }) => {
        impl $crate::wire::Wire for $name {
            fn schema(types: &mut $crate::wire::Types) -> ::serde_json::Value {
                types.named(stringify!($name), |_types| {
                    $crate::wire::object(concat!($($doc),*), $closed, vec![$(
                        $crate::wire::Field {
                            name: stringify!($field),
                            doc: concat!($($field_doc),*),
                            optional: <$type as $crate::wire::Wire>::OPTIONAL,
                            schema: <$type as $crate::wire::Wire>::schema(_types),
                        },
                    )*])
                })
            }

            fn check(&self) -> Result<(), $crate::wire::Unfit> {
                $($crate::wire::Wire::check(&self.$field)?;)*
                Ok(())
            }
        }
    };
}

/// Declares structs that travel in answers: a reader ignores fields it does
/// not know. An `Option` that is `None` is left out.
macro_rules! answers {
    ($(
        $(#[doc = $doc:expr])*
        $(#[derive($derive:ident)])?
        pub struct $name:ident {
            $($(#[doc = $field_doc:expr])* pub $field:ident: $type:ty,)*
        }
    )+) => {$(
        $(#[doc = $doc])*
        $(#[derive($derive)])?
        #[derive(Clone, Debug, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
        pub struct $name {
            $(
                $(#[doc = $field_doc])*
                #[serde(skip_serializing_if = "crate::wire::Wire::absent")]
                pub $field: $type,
            )*
        }
        wire_struct!($name, false, [$($doc),*], { $([$($field_doc),*] $field: $type,)* });
    )+};
}

/// Declares structs that travel in requests: reading one refuses fields and
/// values this version does not know. An `Option` that is `None` is left out.
macro_rules! requests {
    ($(
        $(#[doc = $doc:expr])*
        $(#[derive($derive:ident)])?
        pub struct $name:ident {
            $($(#[doc = $field_doc:expr])* pub $field:ident: $type:ty,)*
        }
    )+) => {$(
        $(#[doc = $doc])*
        $(#[derive($derive)])?
        #[derive(Clone, Debug, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
        // `remote` makes the derived code inherent functions, so that the
        // `Deserialize` below, the only way in, can check what was read.
        #[serde(remote = "Self", deny_unknown_fields)]
        pub struct $name {
            $(
                $(#[doc = $field_doc])*
                #[serde(skip_serializing_if = "crate::wire::Wire::absent")]
                pub $field: $type,
            )*
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                $name::serialize(self, s)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let request = $name::deserialize(d)?;
                $crate::wire::Wire::check(&request).map_err(::serde::de::Error::custom)?;
                Ok(request)
            }
        }

        wire_struct!($name, true, [$($doc),*], { $([$($field_doc),*] $field: $type,)* });
    )+};
}

impl Wire for () {
    const NOTHING: bool = true;
    fn schema(_: &mut Types) -> Value {
        Value::Null
    }
}

impl Wire for String {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "string" })
    }
}

impl Wire for bool {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "boolean" })
    }
}

impl Wire for u16 {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "integer", "minimum": 0, "maximum": u16::MAX })
    }
}

impl Wire for u32 {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "integer", "minimum": 0, "maximum": u32::MAX })
    }
}

impl Wire for u64 {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "integer", "minimum": 0, "maximum": MAX_NUMBER })
    }

    fn check(&self) -> Result<(), Unfit> {
        if *self > MAX_NUMBER {
            return Err(Unfit::TooLarge);
        }
        Ok(())
    }
}

/// Any JSON object: the description itself.
impl Wire for Value {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "object" })
    }
}

impl<T: Wire> Wire for Option<T> {
    const OPTIONAL: bool = true;

    fn schema(types: &mut Types) -> Value {
        T::schema(types)
    }

    fn check(&self) -> Result<(), Unfit> {
        self.as_ref().map_or(Ok(()), T::check)
    }

    fn absent(&self) -> bool {
        self.is_none()
    }
}

impl<T: Wire> Wire for Box<T> {
    const OPTIONAL: bool = T::OPTIONAL;

    fn schema(types: &mut Types) -> Value {
        T::schema(types)
    }

    fn check(&self) -> Result<(), Unfit> {
        T::check(self)
    }

    fn absent(&self) -> bool {
        T::absent(self)
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn schema(types: &mut Types) -> Value {
        json!({ "type": "array", "items": T::schema(types) })
    }

    fn check(&self) -> Result<(), Unfit> {
        self.iter().try_for_each(T::check)
    }
}

/// One page of a list (section 4, "Lists").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// The entries.
    pub items: Vec<T>,
    /// What to pass as `after` for the next page; missing on the last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
}

impl<T: Wire> Wire for Page<T> {
    fn schema(types: &mut Types) -> Value {
        let fields = vec![
            Field {
                name: "items",
                doc: "The entries.",
                optional: false,
                schema: Vec::<T>::schema(types),
            },
            Field {
                name: "next",
                doc: "What to pass as `after` for the next page; missing on the last.",
                optional: true,
                schema: u64::schema(types),
            },
        ];
        object("One page of a list.", false, fields)
    }
}

requests! {
    /// A request with nothing to say: `{}`.
    #[derive(Default)]
    pub struct Empty {}
}
