-module(sentinel_mitm_ffi).
-export([request_complete/1, port_available/1]).

request_complete(Bin) when is_binary(Bin) ->
    case binary:match(Bin, <<"\r\n\r\n">>) of
        nomatch -> false;
        {Pos, 4} ->
            Head = binary:part(Bin, 0, Pos),
            Len = content_length(Head),
            byte_size(Bin) - (Pos + 4) >= Len
    end.

content_length(Head) ->
    Lines = binary:split(Head, <<"\r\n">>, [global]),
    find_length(Lines, 0).

find_length([], Acc) -> Acc;
find_length([Line | Rest], Acc) ->
    Lower = lowercase_bin(Line),
    case binary:match(Lower, <<"content-length:">>) of
        {0, 15} ->
            Value = trim_bin(binary:part(Line, 15, byte_size(Line) - 15)),
            try binary_to_integer(Value) of
                N when N >= 0 -> N
            catch _:_ -> 0
            end;
        _ -> find_length(Rest, Acc)
    end.

lowercase_bin(Bin) ->
    << <<(lower_char(C))>> || <<C>> <= Bin >>.

lower_char(C) when C >= $A, C =< $Z -> C + 32;
lower_char(C) -> C.

trim_bin(Bin) ->
    trim_right(trim_left(Bin)).

trim_left(<<C, Rest/binary>>) when C =:= $\s; C =:= $\t -> trim_left(Rest);
trim_left(Bin) -> Bin.

trim_right(Bin) ->
    Size = byte_size(Bin),
    case Size of
        0 -> Bin;
        _ ->
            Last = binary:at(Bin, Size - 1),
            case Last =:= $\s orelse Last =:= $\t of
                true -> trim_right(binary:part(Bin, 0, Size - 1));
                false -> Bin
            end
    end.


%% Preflight the common bind-conflict case outside the listener owner. The
%% socket is closed immediately; the isolated owner still handles races.
port_available(Port) when is_integer(Port) ->
    case gen_tcp:listen(Port, [binary, {packet, raw}, {active, false}, {reuseaddr, false}]) of
        {ok, Socket} ->
            gen_tcp:close(Socket),
            true;
        {error, _} -> false
    end.
