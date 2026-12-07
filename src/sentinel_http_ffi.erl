-module(sentinel_http_ffi).
-export([request/5]).

%% Small hackney wrapper that exposes proxy routing. gleam_hackney does not
%% currently pass hackney options through, so egress profiles are applied
%% here. ProxyUrl is empty for direct egress.
request(Method, Url, Headers, Body, ProxyUrl) ->
    Base = [with_body, {follow_redirect, false}, {recv_timeout, 15000}],
    Options = case ProxyUrl of
        <<>> -> Base;
        _ -> [{proxy, ProxyUrl} | Base]
    end,
    case hackney:request(Method, Url, Headers, Body, Options) of
        {ok, Status, RespHeaders, RespBody} -> {ok, {Status, RespHeaders, RespBody}};
        {ok, Status, RespHeaders} -> {ok, {Status, RespHeaders, <<>>}};
        {error, Reason} -> {error, unicode:characters_to_binary(io_lib:format("~p", [Reason]))}
    end.
