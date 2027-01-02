import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.tools.*;

// Trusted source-launch helper; submitted source is parsed and attributed,
// never generated or run. Compiler discovery is closed to explicit files.
class JavaClosedBindingProbe {
    static final class Unsupported extends RuntimeException {}
    static void require(boolean ok){if(!ok)throw new Unsupported();}
    record Loc(String path,long start,long end) {
        String fields(){return path+"\t"+start+"\t"+end;}
    }
    static String scalar(TypeMirror type,boolean allowVoid){
        require(type!=null);
        return switch(type.getKind()){
            case INT -> "int"; case LONG -> "long"; case BOOLEAN -> "boolean";
            case VOID -> {require(allowVoid);yield "void";}
            default -> throw new Unsupported();
        };
    }
    static final Set<Tree.Kind> admitted=EnumSet.of(
        Tree.Kind.COMPILATION_UNIT,Tree.Kind.PACKAGE,Tree.Kind.CLASS,Tree.Kind.MODIFIERS,Tree.Kind.METHOD,
        Tree.Kind.VARIABLE,Tree.Kind.PRIMITIVE_TYPE,Tree.Kind.IDENTIFIER,Tree.Kind.MEMBER_SELECT,Tree.Kind.BLOCK,
        Tree.Kind.RETURN,Tree.Kind.IF,Tree.Kind.EXPRESSION_STATEMENT,Tree.Kind.METHOD_INVOCATION,Tree.Kind.PARENTHESIZED,
        Tree.Kind.INT_LITERAL,Tree.Kind.LONG_LITERAL,Tree.Kind.BOOLEAN_LITERAL,Tree.Kind.PLUS,Tree.Kind.MINUS,
        Tree.Kind.MULTIPLY,Tree.Kind.DIVIDE,Tree.Kind.REMAINDER,Tree.Kind.EQUAL_TO,Tree.Kind.NOT_EQUAL_TO,
        Tree.Kind.LESS_THAN,Tree.Kind.LESS_THAN_EQUAL,Tree.Kind.GREATER_THAN,Tree.Kind.GREATER_THAN_EQUAL,
        Tree.Kind.CONDITIONAL_AND,Tree.Kind.CONDITIONAL_OR,Tree.Kind.LOGICAL_COMPLEMENT,Tree.Kind.UNARY_MINUS
    );
    static void validate(CompilationUnitTree unit){
        require(unit.getImports().isEmpty()&&unit.getModule()==null&&unit.getPackageAnnotations().isEmpty()&&
            unit.getTypeDecls().size()==1&&unit.getTypeDecls().getFirst() instanceof ClassTree);
        final int[] nodes={0},depth={0};
        new TreeScanner<Void,Void>() {
            @Override public Void scan(Tree n,Void unused){
                if(n==null)return null;
                require(admitted.contains(n.getKind())&&++nodes[0]<=2048&&++depth[0]<=64);
                try{return super.scan(n,unused);}finally{depth[0]--;}
            }
            @Override public Void visitClass(ClassTree n,Void unused){
                require(n.getExtendsClause()==null&&n.getImplementsClause().isEmpty()&&n.getTypeParameters().isEmpty()&&
                    n.getPermitsClause().isEmpty()&&n.getModifiers().getAnnotations().isEmpty()&&
                    Set.of(Modifier.PUBLIC,Modifier.FINAL).containsAll(n.getModifiers().getFlags())&&
                    n.getMembers().stream().allMatch(m->m instanceof MethodTree));
                return super.visitClass(n,unused);
            }
            @Override public Void visitMethod(MethodTree n,Void unused){
                require(n.getReturnType()!=null&&n.getModifiers().getFlags().contains(Modifier.STATIC)&&
                    Set.of(Modifier.STATIC,Modifier.PUBLIC,Modifier.PRIVATE,Modifier.PROTECTED,Modifier.FINAL).containsAll(n.getModifiers().getFlags())&&
                    n.getModifiers().getAnnotations().isEmpty()&&n.getTypeParameters().isEmpty()&&n.getThrows().isEmpty()&&
                    n.getBody()!=null&&n.getDefaultValue()==null&&n.getReceiverParameter()==null);
                return super.visitMethod(n,unused);
            }
            @Override public Void visitVariable(VariableTree n,Void unused){
                require(n.getModifiers().getAnnotations().isEmpty()&&Set.of(Modifier.FINAL).containsAll(n.getModifiers().getFlags()));
                return super.visitVariable(n,unused);
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree n,Void unused){
                require(n.getTypeArguments().isEmpty()&&(n.getMethodSelect() instanceof IdentifierTree||n.getMethodSelect() instanceof MemberSelectTree));
                return super.visitMethodInvocation(n,unused);
            }
        }.scan(unit,null);
    }
    static void analyze(String[] args) throws Exception{
        require(args.length>=1&&args.length<=8);
        var inventory=new HashMap<Path,String>();var lengths=new HashMap<String,Long>();
        for(String a:args){
            require(a.matches("(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.java")&&a.length()<=200);
            Path file=Path.of(a).toAbsolutePath().normalize();
            require(!inventory.containsKey(file)&&Files.isRegularFile(file)&&Files.size(file)>0&&Files.size(file)<=8192);
            inventory.put(file,a);lengths.put(a,Files.size(file));
        }
        var compiler=ToolProvider.getSystemJavaCompiler();require(compiler!=null);
        var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var manager=compiler.getStandardFileManager(diagnostics,Locale.ROOT,java.nio.charset.StandardCharsets.US_ASCII)){
            manager.setLocationFromPaths(StandardLocation.CLASS_PATH,List.of());
            manager.setLocationFromPaths(StandardLocation.SOURCE_PATH,List.of());
            manager.setLocationFromPaths(StandardLocation.ANNOTATION_PROCESSOR_PATH,List.of());
            var task=(JavacTask)compiler.getTask(null,manager,diagnostics,List.of("-source","17","-target","17","-proc:none","-implicit:none","-Xlint:-options"),null,
                manager.getJavaFileObjectsFromPaths(Arrays.stream(args).map(Path::of).toList()));
            var units=new ArrayList<CompilationUnitTree>();task.parse().forEach(units::add);
            require(units.size()==args.length);
            boolean syntaxError=diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR);
            if(!syntaxError){for(var u:units)validate(u);task.analyze();}
            var errors=diagnostics.getDiagnostics().stream().filter(d->d.getKind()==Diagnostic.Kind.ERROR).toList();
            if(!errors.isEmpty()){
                require(errors.size()<=64);
                var output=new ArrayList<String>();
                for(var d:errors){
                    var path=d.getSource()==null?null:inventory.get(Path.of(d.getSource().toUri()).toAbsolutePath().normalize());
                    require(path!=null&&d.getStartPosition()>=0&&d.getEndPosition()>=d.getStartPosition()&&d.getEndPosition()<=lengths.get(path)&&d.getCode().matches("[a-z0-9._]+"));
                    output.add("ERROR\t"+path+"\t"+d.getStartPosition()+"\t"+d.getEndPosition()+"\t"+d.getCode());
                }
                System.out.println("REJECTED");output.forEach(System.out::println);return;
            }
            var trees=Trees.instance(task);var positions=trees.getSourcePositions();var records=new ArrayList<String>();
            var declarations=new HashMap<Element,Loc>();
            class Reporter extends TreePathScanner<Void,Void>{
                boolean collecting;
                Reporter(boolean collecting){this.collecting=collecting;}
                Loc loc(TreePath path){
                    if(path==null)return null;
                    var unit=path.getCompilationUnit();var tree=path.getLeaf();
                    var name=inventory.get(Path.of(unit.getSourceFile().toUri()).toAbsolutePath().normalize());
                    long s=positions.getStartPosition(unit,tree),e=positions.getEndPosition(unit,tree);
                    if(name==null||s<0||e<=s||e>lengths.get(name))return null;
                    return new Loc(name,s,e);
                }
                void emit(String line){require(records.size()<1024);records.add(line);}
                void declare(Element element,Loc place,String kind,String name,String type,String params){
                    require(element!=null&&place!=null&&name.matches("[A-Za-z_][A-Za-z0-9_]*")&&declarations.size()<512&&!declarations.containsKey(element));
                    declarations.put(element,place);emit("DECL\t"+place.fields()+"\t"+kind+"\t"+name+"\t"+type+"\t"+params);
                }
                @Override public Void visitMethod(MethodTree n,Void unused){
                    var place=loc(getCurrentPath());if(place==null)return null; // synthetic constructor
                    var method=(ExecutableElement)trees.getElement(getCurrentPath());require(method!=null&&method.getModifiers().contains(Modifier.STATIC));
                    var params=method.getParameters().stream().map(p->scalar(p.asType(),false)).toList();
                    if(collecting)declare(method,place,"METHOD",method.getSimpleName().toString(),scalar(method.getReturnType(),true),String.join(",",params));
                    return super.visitMethod(n,unused);
                }
                @Override public Void visitVariable(VariableTree n,Void unused){
                    var place=loc(getCurrentPath());require(place!=null);
                    var variable=(VariableElement)trees.getElement(getCurrentPath());
                    require(variable!=null&&Set.of(ElementKind.PARAMETER,ElementKind.LOCAL_VARIABLE).contains(variable.getKind()));
                    if(collecting)declare(variable,place,variable.getKind().name(),variable.getSimpleName().toString(),scalar(variable.asType(),false),"-");
                    return super.visitVariable(n,unused);
                }
                @Override public Void visitIdentifier(IdentifierTree n,Void unused){
                    if(!collecting){
                        var element=trees.getElement(getCurrentPath());
                        if(element instanceof VariableElement v){
                            var target=declarations.get(v);var place=loc(getCurrentPath());
                            require(target!=null&&place!=null);
                            emit("REF\t"+place.fields()+"\t"+target.fields()+"\t"+scalar(v.asType(),false));
                        }
                    }
                    return super.visitIdentifier(n,unused);
                }
                @Override public Void visitMemberSelect(MemberSelectTree n,Void unused){
                    if(!collecting){
                        var element=trees.getElement(getCurrentPath());
                        require(element instanceof PackageElement||element!=null&&loc(trees.getPath(element))!=null&&
                            (element instanceof ExecutableElement||element instanceof TypeElement));
                    }
                    return super.visitMemberSelect(n,unused);
                }
                @Override public Void visitMethodInvocation(MethodInvocationTree n,Void unused){
                    if(!collecting){
                        var target=trees.getElement(getCurrentPath()) instanceof ExecutableElement e?e:null;
                        require(target!=null&&declarations.containsKey(target)&&target.getParameters().size()==n.getArguments().size());
                        var path=getCurrentPath();Loc caller=null;
                        for(var p=path;p!=null;p=p.getParentPath())if(p.getLeaf() instanceof MethodTree){caller=declarations.get(trees.getElement(p));break;}
                        var place=loc(path);require(caller!=null&&place!=null);
                        var params=new ArrayList<String>();
                        for(int i=0;i<n.getArguments().size();i++)params.add(scalar(trees.getTypeMirror(new TreePath(path,n.getArguments().get(i))),false)+":"+scalar(target.getParameters().get(i).asType(),false));
                        emit("CALL\t"+place.fields()+"\t"+caller.fields()+"\t"+declarations.get(target).fields()+"\t"+target.getSimpleName()+"\t"+scalar(target.getReturnType(),true)+"\t"+String.join(",",params));
                    }
                    return super.visitMethodInvocation(n,unused);
                }
            }
            for(var unit:units)new Reporter(true).scan(unit,null);
            for(var unit:units)new Reporter(false).scan(unit,null);
            require(!declarations.isEmpty());
            System.out.println("SEMANTICS");records.forEach(System.out::println);
        }
    }
    public static void main(String[] args){
        try{analyze(args);}catch(Unsupported e){System.out.println("UNSUPPORTED");}catch(Exception e){System.out.println("UNCONFIRMED");}
    }
}
