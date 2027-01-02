const JS = Base.JuliaSyntax
function emit(xs...)
    println(join(xs, '\t'))
end
function validate_expr(ex, known)
    if ex isa Symbol || ex isa Int
        return
    end
    ex isa Expr && ex.head == :call || error("unsupported expression")
    name=ex.args[1]
    name isa Symbol || error("outside call")
    if name in (:+,:-)
        length(ex.args)==3 || error("arity")
    else
        haskey(known,name) && known[name]==length(ex.args)-1 || error("foreign call")
    end
    foreach(x->validate_expr(x,known),ex.args[2:end])
end
function main()
    source=read("fixture.jl",String)
    syntax=JS.parseall(JS.SyntaxNode,source)
    println("BEGIN")
    function tokens(n)
        if isempty(JS.children(n))
            kind=string(JS.kind(n))
            if kind=="Identifier" || kind in ("+","-")
                emit("TOKEN",kind,JS.sourcetext(n),JS.first_byte(n)-1,JS.last_byte(n))
            end
        else
            foreach(tokens,JS.children(n))
        end
    end
    tokens(syntax)
    parsed=Meta.parseall(source)
    known=Dict{Symbol,Int}()
    m=Module(:Fixture)
    for ex in parsed.args
        ex isa LineNumberNode && continue
        ex isa Expr && ex.head==:function && length(ex.args)==2 || error("outside declaration")
        sig,body=ex.args
        sig isa Expr && sig.head==:call && sig.args[1] isa Symbol || error("outside signature")
        name=sig.args[1]
        !haskey(known,name) && 1<=length(sig.args)-1<=4 || error("function")
        for p in sig.args[2:end]
            p isa Expr && p.head==:(::) && p.args[1] isa Symbol && p.args[2]==:Int || error("type constraint")
        end
        body isa Expr && body.head==:block || error("outside body")
        work=filter(x->!(x isa LineNumberNode),body.args)
        length(work) in (1,2) || error("body size")
        if length(work)==2
            assign=work[1]
            assign isa Expr && assign.head==:(=) && assign.args[1] isa Symbol || error("assignment")
            validate_expr(assign.args[2],known)
        end
        validate_expr(work[end],known)
        Core.eval(m,ex) # closed function definition only; no admitted function is invoked
        known[name]=length(sig.args)-1
    end
    for name in sort(collect(keys(known)))
        arity=known[name]
        f=getfield(m,name)
        inferred=code_typed(f,Tuple{fill(Int,arity)...};optimize=false)
        length(inferred)==1 || error("inference ambiguity")
        ci,return_type=first(inferred)
        emit("FUNCTION",name,arity,string(return_type))
        for i in 2:length(ci.slotnames)
            emit("SLOT",name,ci.slotnames[i],i,string(ci.slottypes[i]))
        end
        unknowns=Set{Symbol}()
        function target(x)
            while x isa Core.SSAValue
                x=ci.code[x.id]
            end
            x isa GlobalRef || error("unsupported callee")
            x
        end
        function walk(x; role="READ")
            if x isa Core.SlotNumber
                x.id>=2 || error("outside slot")
                emit(role,name,ci.slotnames[x.id],x.id)
            elseif x isa Expr && x.head==:(=)
                x.args[1] isa Core.SlotNumber || error("assignment slot")
                walk(x.args[1];role="WRITE");walk(x.args[2])
            elseif x isa Expr && x.head==:call
                callee=target(x.args[1])
                if callee.mod===m && haskey(known,callee.name)
                    emit("CALL",name,callee.name,length(x.args)-1)
                elseif callee.name in (:+,:-) && callee.mod in (Base,m)
                    emit("OP",name,callee.name,length(x.args)-1)
                else
                    error("outside native callee")
                end
                foreach(walk,x.args[2:end])
            elseif x isa GlobalRef
                if !isdefined(x.mod,x.name) && !(x.name in (:+,:-))
                    push!(unknowns,x.name)
                end
            elseif x isa Core.ReturnNode
                isdefined(x,:val) && walk(x.val)
            elseif x isa Core.SSAValue || x isa Int || x === nothing
                return
            else
                error("unrecognized native IR")
            end
        end
        foreach(walk,ci.code)
        for v in sort(collect(unknowns))
            emit("UNKNOWN",name,v)
        end
    end
    println("END")
end
try
    main()
catch
    println("UNCONFIRMED")
    exit(1)
end
