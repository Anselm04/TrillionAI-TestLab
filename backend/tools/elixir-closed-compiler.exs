try do
  source = File.read!("fixture.ex")
  {:ok, ast} = Code.string_to_quoted(source, columns: true, token_metadata: true)
  {:defmodule, _, [{:__aliases__, _, [:Fixture]}, [do: {:__block__, _, forms}]]} = ast
  emit = fn tag, owner, name, arity, meta ->
    IO.puts(Enum.join(["P", tag, owner, name, arity, Keyword.fetch!(meta,:line), Keyword.fetch!(meta,:column)], "\t"))
  end
  literal = fn layer, owner, type, value -> IO.puts(Enum.join(["LITERAL",layer,owner,type,value],"\t")) end
  expr = fn
    _, {name, meta, nil}, owner, _ when is_atom(name) -> emit.("REF", owner, name, 0, meta)
    _, value, owner, _ when is_integer(value) -> literal.("P",owner,"integer",value)
    _, value, owner, _ when is_float(value) -> literal.("P",owner,"float",value)
    _, value, owner, _ when is_boolean(value) -> literal.("P",owner,"boolean",value)
    r, {op, _, [left,right]}, owner, known when op in [:+,:-] ->
      r.(r,left,owner,known);r.(r,right,owner,known)
    r, {name, meta, args}, owner, known when is_atom(name) and is_list(args) ->
      true = Map.get(known,name)==length(args)
      emit.("CALL",owner,name,length(args),meta)
      Enum.each(args, &r.(r,&1,owner,known))
    _, _, _, _ -> raise "outside AST"
  end
  IO.puts("BEGIN")
  known = Enum.reduce(Enum.chunk_every(forms,2), %{}, fn
    [{:@,_,[{:spec,_,[{:"::",_,[{name,sm,types},{return_type,_,[]}]}]}]},
     {:def,_,[{name,dm,params},[do: body]]}], known ->
      true = not Map.has_key?(known,name) and length(params)==length(types)
      native_types=Enum.map(types, fn {t,_,[]} when t in [:integer,:float,:boolean] -> t end)
      true = return_type in [:integer,:float,:boolean]
      IO.puts(Enum.join(["SPEC_TYPES",name,Enum.join(native_types,","),return_type],"\t"))
      emit.("SPEC",name,name,length(types),sm)
      emit.("FUNCTION",name,name,length(params),dm)
      Enum.each(params, fn {v,meta,nil} -> emit.("PARAM",name,v,0,meta) end)
      case body do
        {:__block__,_,[{:=,_,[{v,meta,nil},right]},tail]} ->
          expr.(expr,right,name,known)
          emit.("LOCAL",name,v,0,meta)
          expr.(expr,tail,name,known)
        _ -> expr.(expr,body,name,known)
      end
      Map.put(known,name,length(params))
    _, _ -> raise "outside AST form"
  end)
  [{Fixture, bytecode}] = Code.compile_quoted(ast,"fixture.ex")
  {:ok,{Fixture,[abstract_code: {:raw_abstract_v1,beam_forms}]}} = :beam_lib.chunks(bytecode,[:abstract_code])
  beam_emit = fn tag, owner, stamp, arity, loc ->
    {l,c} = case loc do {line,col} -> {line,col}; line when is_integer(line) -> {line,0} end
    IO.puts(Enum.join(["B",tag,owner,stamp,arity,l,c],"\t"))
  end
  beam_expr = fn
    _, {:var,loc,stamp}, owner -> beam_emit.("REF",owner,stamp,0,loc)
    _, {:integer,_,value}, owner -> literal.("B",owner,"integer",value)
    _, {:float,_,value}, owner -> literal.("B",owner,"float",value)
    _, {:atom,_,value}, owner when is_boolean(value) -> literal.("B",owner,"boolean",value)
    r, {:op,_,op,left,right}, owner when op in [:+,:-] -> r.(r,left,owner);r.(r,right,owner)
    r, {:call,loc,{:atom,_,name},args}, owner ->
      beam_emit.("CALL",owner,name,length(args),loc)
      Enum.each(args,&r.(r,&1,owner))
    r, {:match,_,{:var,loc,stamp},right}, owner ->
      r.(r,right,owner)
      beam_emit.("LOCAL",owner,stamp,0,loc)
    _,_,_ -> raise "outside backend AST"
  end
  functions = Enum.filter(beam_forms,fn
    {:function,_,name,_,_} -> name != :__info__
    _ -> false
  end)
  true = length(functions)==map_size(known)
  Enum.each(functions,fn {:function,loc,name,arity,[{:clause,_,params,[],body}]} ->
    true = Map.get(known,name)==arity
    beam_emit.("FUNCTION",name,name,arity,loc)
    Enum.each(params,fn {:var,p,stamp}->beam_emit.("PARAM",name,stamp,0,p) end)
    Enum.each(body,&beam_expr.(beam_expr,&1,name))
  end)
  IO.puts("END")
rescue
  e in CompileError ->
    IO.puts("REJECTED\t#{e.line}\t#{String.replace(e.description,~r/[\t\n\r]/," ")}")
  _ ->
    IO.puts("UNCONFIRMED")
    System.halt(1)
end
