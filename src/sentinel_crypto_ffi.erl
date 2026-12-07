-module(sentinel_crypto_ffi).
-export([pbkdf2_sha256/4, hex_encode/1, hex_decode/1]).

pbkdf2_sha256(Password, Salt, Iterations, Length) ->
    crypto:pbkdf2_hmac(sha256, Password, Salt, Iterations, Length).

hex_encode(Bin) ->
    binary:encode_hex(Bin).

hex_decode(Bin) ->
    try {ok, binary:decode_hex(Bin)} catch _:_ -> error end.
