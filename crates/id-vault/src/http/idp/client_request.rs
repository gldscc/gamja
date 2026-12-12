use super::ClientRequest;
use serde_json::Value;

impl<'de> serde::Deserialize<'de> for ClientRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct RequestVisitor;

        impl<'de> serde::de::Visitor<'de> for RequestVisitor {
            type Value = ClientRequest;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an OAuth client request")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<ClientRequest, A::Error> {
                use serde::de::Error as _;
                // Reject duplicate credentials before a JSON object can collapse them.
                let mut fields = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry()? {
                    if fields.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate client field"));
                    }
                }
                let client_secret = match fields.remove("client_secret") {
                    None => None,
                    Some(Value::String(raw)) if !raw.is_empty() => Some(raw),
                    _ => return Err(A::Error::custom("invalid client secret")),
                };
                let metadata = match fields.remove("client") {
                    Some(client) if fields.is_empty() => client,
                    Some(_) => return Err(A::Error::custom("ambiguous client metadata")),
                    None => Value::Object(fields),
                };
                let client = serde_json::from_value(metadata)
                    .map_err(|_| A::Error::custom("invalid client metadata"))?;
                Ok(ClientRequest {
                    client,
                    client_secret,
                })
            }
        }

        d.deserialize_map(RequestVisitor)
    }
}
