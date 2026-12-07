//// Console user accounts. Password verification happens in `store/users`;
//// this model deliberately never exposes password digests in JSON.

import gleam/dynamic/decode
import gleam/json

pub type User {
  User(id: Int, username: String, created_at: String)
}

pub fn decoder() -> decode.Decoder(User) {
  use id <- decode.field(0, decode.int)
  use username <- decode.field(1, decode.string)
  use created_at <- decode.field(2, decode.string)
  decode.success(User(id:, username:, created_at:))
}

pub fn to_json(user: User) -> json.Json {
  json.object([
    #("id", json.int(user.id)),
    #("username", json.string(user.username)),
    #("created_at", json.string(user.created_at)),
  ])
}
