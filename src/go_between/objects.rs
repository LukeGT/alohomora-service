//! The objects of the Secret Service API: their paths, and what they say about themselves. **A path has
//! ids and never a label.** Only aliases are names, and they are looked up and never joined to anything.

use zbus::zvariant::{ObjectPath, OwnedObjectPath};

use crate::{
    program_socket::Target,
    root_core::ids::{CollectionId, ItemId},
};

pub const BASE: &str = "/org/freedesktop/secrets";
pub const SERVICE: &str = "org.freedesktop.Secret.Service";
pub const COLLECTION: &str = "org.freedesktop.Secret.Collection";
pub const ITEM: &str = "org.freedesktop.Secret.Item";
pub const SESSION: &str = "org.freedesktop.Secret.Session";
pub const PROMPT: &str = "org.freedesktop.Secret.Prompt";
pub const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
pub const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
pub const PEER: &str = "org.freedesktop.DBus.Peer";

/// How a path names a collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Id(CollectionId),
    Alias(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Service,
    Collection(Place),
    Item(Place, ItemId),
    Session,
    Prompt,
    /// Only there to be walked through.
    Collections,
    Aliases,
    Above,
}

impl Object {
    /// `None` if there can be nothing of that name.
    pub fn at(path: &str) -> Option<Self> {
        let Some(rest) = path.strip_prefix(BASE) else {
            let above = path == "/" || BASE.strip_prefix(path)?.starts_with('/');
            return above.then_some(Self::Above);
        };
        let parts: Vec<_> = rest.split('/').skip(1).collect();
        let id = |text: &str| CollectionId::try_from(text.to_owned()).ok();
        let item = |text: &str| ItemId::try_from(text.to_owned()).ok();
        Some(match parts[..] {
            [] if rest.is_empty() => Self::Service,
            ["collection"] => Self::Collections,
            ["aliases"] => Self::Aliases,
            ["collection", collection] => Self::Collection(Place::Id(id(collection)?)),
            ["collection", collection, one] => Self::Item(Place::Id(id(collection)?), item(one)?),
            ["aliases", alias] => Self::Collection(Place::Alias(alias.to_owned())),
            ["aliases", alias, one] => Self::Item(Place::Alias(alias.to_owned()), item(one)?),
            ["session", _] => Self::Session,
            ["prompt", _] => Self::Prompt,
            _ => return None,
        })
    }

    /// Its own interface.
    pub fn interface(&self) -> Option<&'static str> {
        Some(match self {
            Self::Service => SERVICE,
            Self::Collection(_) => COLLECTION,
            Self::Item(..) => ITEM,
            Self::Session => SESSION,
            Self::Prompt => PROMPT,
            Self::Collections | Self::Aliases | Self::Above => return None,
        })
    }

    pub fn introspect(&self, children: &[String]) -> String {
        let own = match self {
            Self::Service => SERVICE_XML,
            Self::Collection(_) => COLLECTION_XML,
            Self::Item(..) => ITEM_XML,
            Self::Session => SESSION_XML,
            Self::Prompt => PROMPT_XML,
            Self::Collections | Self::Aliases | Self::Above => "",
        };
        let children: String = children
            .iter()
            .map(|child| format!("  <node name=\"{child}\"/>\n"))
            .collect();
        format!("{DOCTYPE}<node>\n{COMMON_XML}{own}{children}</node>\n")
    }
}

/// `last` has to be made of letters, digits and `_`.
fn path(parts: &[&str]) -> OwnedObjectPath {
    let path = [&[BASE], parts].concat().join("/");
    OwnedObjectPath::try_from(path).expect("ids and aliases are made of allowed characters")
}

pub fn collection_path(id: &CollectionId) -> OwnedObjectPath {
    path(&["collection", &id.to_string()])
}

/// Of an item or of a collection.
pub fn target_path(target: &Target) -> OwnedObjectPath {
    let collection = target.collection.to_string();
    match &target.item {
        Some(item) => path(&["collection", &collection, &item.to_string()]),
        None => path(&["collection", &collection]),
    }
}

/// `None` for an alias that no path can have.
pub fn alias_path(alias: &str) -> Option<OwnedObjectPath> {
    OwnedObjectPath::try_from(format!("{BASE}/aliases/{alias}")).ok()
}

pub fn new_path(kind: &str) -> OwnedObjectPath {
    path(&[kind, &uuid::Uuid::new_v4().simple().to_string()])
}

pub fn no_path() -> OwnedObjectPath {
    ObjectPath::from_static_str_unchecked("/").into()
}

const DOCTYPE: &str =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"
 \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n";

const COMMON_XML: &str = r#"  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
    <method name="Set">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="in"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="interface_name" type="s"/>
      <arg name="changed_properties" type="a{sv}"/>
      <arg name="invalidated_properties" type="as"/>
    </signal>
  </interface>
"#;

const SERVICE_XML: &str = r#"  <interface name="org.freedesktop.Secret.Service">
    <method name="OpenSession">
      <arg name="algorithm" type="s" direction="in"/>
      <arg name="input" type="v" direction="in"/>
      <arg name="output" type="v" direction="out"/>
      <arg name="result" type="o" direction="out"/>
    </method>
    <method name="CreateCollection">
      <arg name="properties" type="a{sv}" direction="in"/>
      <arg name="alias" type="s" direction="in"/>
      <arg name="collection" type="o" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg name="attributes" type="a{ss}" direction="in"/>
      <arg name="unlocked" type="ao" direction="out"/>
      <arg name="locked" type="ao" direction="out"/>
    </method>
    <method name="Unlock">
      <arg name="objects" type="ao" direction="in"/>
      <arg name="unlocked" type="ao" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="Lock">
      <arg name="objects" type="ao" direction="in"/>
      <arg name="locked" type="ao" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="GetSecrets">
      <arg name="items" type="ao" direction="in"/>
      <arg name="session" type="o" direction="in"/>
      <arg name="secrets" type="a{o(oayays)}" direction="out"/>
    </method>
    <method name="ReadAlias">
      <arg name="name" type="s" direction="in"/>
      <arg name="collection" type="o" direction="out"/>
    </method>
    <method name="SetAlias">
      <arg name="name" type="s" direction="in"/>
      <arg name="collection" type="o" direction="in"/>
    </method>
    <property name="Collections" type="ao" access="read"/>
    <signal name="CollectionCreated"><arg name="collection" type="o"/></signal>
    <signal name="CollectionDeleted"><arg name="collection" type="o"/></signal>
    <signal name="CollectionChanged"><arg name="collection" type="o"/></signal>
  </interface>
"#;

const COLLECTION_XML: &str = r#"  <interface name="org.freedesktop.Secret.Collection">
    <method name="Delete"><arg name="prompt" type="o" direction="out"/></method>
    <method name="SearchItems">
      <arg name="attributes" type="a{ss}" direction="in"/>
      <arg name="results" type="ao" direction="out"/>
    </method>
    <method name="CreateItem">
      <arg name="properties" type="a{sv}" direction="in"/>
      <arg name="secret" type="(oayays)" direction="in"/>
      <arg name="replace" type="b" direction="in"/>
      <arg name="item" type="o" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <property name="Items" type="ao" access="read"/>
    <property name="Label" type="s" access="readwrite"/>
    <property name="Locked" type="b" access="read"/>
    <property name="Created" type="t" access="read"/>
    <property name="Modified" type="t" access="read"/>
    <signal name="ItemCreated"><arg name="item" type="o"/></signal>
    <signal name="ItemDeleted"><arg name="item" type="o"/></signal>
    <signal name="ItemChanged"><arg name="item" type="o"/></signal>
  </interface>
"#;

const ITEM_XML: &str = r#"  <interface name="org.freedesktop.Secret.Item">
    <method name="Delete"><arg name="prompt" type="o" direction="out"/></method>
    <method name="GetSecret">
      <arg name="session" type="o" direction="in"/>
      <arg name="secret" type="(oayays)" direction="out"/>
    </method>
    <method name="SetSecret"><arg name="secret" type="(oayays)" direction="in"/></method>
    <property name="Locked" type="b" access="read"/>
    <property name="Attributes" type="a{ss}" access="readwrite"/>
    <property name="Label" type="s" access="readwrite"/>
    <property name="Type" type="s" access="read"/>
    <property name="Created" type="t" access="read"/>
    <property name="Modified" type="t" access="read"/>
  </interface>
"#;

const SESSION_XML: &str = r#"  <interface name="org.freedesktop.Secret.Session">
    <method name="Close"/>
  </interface>
"#;

const PROMPT_XML: &str = r#"  <interface name="org.freedesktop.Secret.Prompt">
    <method name="Prompt"><arg name="window-id" type="s" direction="in"/></method>
    <method name="Dismiss"/>
    <signal name="Completed">
      <arg name="dismissed" type="b"/>
      <arg name="result" type="v"/>
    </signal>
  </interface>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::hostile_names;

    #[test]
    fn a_path_names_ids_and_nothing_else() {
        let collection = CollectionId::from_bytes([0xab; 16]);
        let item = ItemId::from_bytes([1; 16]);
        let target = Target {
            collection,
            item: Some(item),
        };
        let path = target_path(&target);
        let own = Object::Item(Place::Id(collection), item);
        assert_eq!(Object::at(&path), Some(own));
        assert_eq!(
            Object::at(&collection_path(&collection)),
            Some(Object::Collection(Place::Id(collection)))
        );
        assert_eq!(Object::at(BASE), Some(Object::Service));
        assert_eq!(Object::at("/"), Some(Object::Above));
        assert_eq!(Object::at("/org/freedesktop"), Some(Object::Above));
        for wrong in ["/org/free", "/org/freedesktop/secretsx", "/collection"] {
            assert_eq!(Object::at(wrong), None, "{wrong}");
        }
        for name in hostile_names()
            .iter()
            .map(String::as_str)
            .chain(["Default", "AB"])
        {
            assert_eq!(
                Object::at(&format!("{BASE}/collection/{name}")),
                None,
                "{name:?}"
            );
        }
    }
}
