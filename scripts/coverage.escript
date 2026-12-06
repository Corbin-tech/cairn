#!/usr/bin/env escript
%% Coverage runner: executes the gleeunit suite under Erlang's `cover`
%% tool against the compiled BEAM files and prints per-module line
%% coverage plus a total. Run after `gleam test` (or `gleam build`):
%%
%%   escript scripts/coverage.escript
%%
%% Exits non-zero if any test fails.

main(_) ->
    Ebins = filelib:wildcard("build/dev/erlang/*/ebin"),
    ok = code:add_pathsa(Ebins),
    AppEbin = "build/dev/erlang/gleam_sentinel/ebin",
    case cover:compile_beam_directory(AppEbin) of
        {ok, _} -> ok;
        {error, Reason} -> erlang:error({cover_compile_failed, Reason});
        Results when is_list(Results) ->
            case [E || {error, _} = E <- Results] of
                [] -> ok;
                Errs -> erlang:error({cover_compile_failed, Errs})
            end
    end,
    TestModules = test_modules(),
    io:format("running ~b test modules under cover~n", [length(TestModules)]),
    Result = eunit:test(TestModules, []),
    report_coverage(),
    case Result of
        ok -> ok;
        _ -> halt(1)
    end.

test_modules() ->
    Files = filelib:wildcard("test/*_test.gleam"),
    [list_to_atom(filename:basename(F, ".gleam")) || F <- Files].

report_coverage() ->
    Modules = [M || M <- cover:modules(), is_app_module(M)],
    {TotalCovered, TotalLines} =
        lists:foldl(
            fun(M, {Cov, Tot}) ->
                {C, N} = line_stats(M),
                Name = atom_to_list(M),
                Pct = pct(C, C + N),
                io:format("  ~-52s ~6.1f%  (~b/~b lines)~n",
                          [Name, Pct, C, C + N]),
                {Cov + C, Tot + C + N}
            end,
            {0, 0},
            lists:sort(Modules)
        ),
    io:format("total line coverage: ~6.1f% (~b/~b)~n",
              [pct(TotalCovered, TotalLines), TotalCovered, TotalLines]),
    ok.

%% Only first-party modules: gleam_sentinel@... (skip *_test and deps).
is_app_module(M) ->
    string:prefix(atom_to_list(M), "gleam_sentinel@") =/= nomatch.

%% {Covered, Total} executable lines for a module; tolerate both
%% analyse/3 result shapes across OTP versions.
line_stats(M) ->
    case cover:analyse(M, coverage, line) of
        {ok, {C, N}} when is_integer(C), is_integer(N) ->
            {C, C + N};
        {ok, Lines} when is_list(Lines) ->
            Covered = length([1 || {_, {1, _}} <- Lines]),
            {Covered, length(Lines)}
    end.

pct(_, 0) -> 0.0;
pct(C, T) -> 100.0 * C / T.
