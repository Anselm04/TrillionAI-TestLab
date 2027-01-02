import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.tools.*;

// Trusted tool run in source-file launch mode. The fixture is only parsed and
// attributed; no class generation, annotation processors or fixture execution.
class JavaBindingProbe {
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !args[0].equals("Fixture.java")) throw new IOException("Fixed fixture required");
        var compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IOException("Compiler module unavailable");
        var errors = new DiagnosticCollector<JavaFileObject>();
        try (var manager = compiler.getStandardFileManager(errors, Locale.ROOT, java.nio.charset.StandardCharsets.US_ASCII)) {
            manager.setLocationFromPaths(StandardLocation.CLASS_PATH, List.of());
            manager.setLocationFromPaths(StandardLocation.SOURCE_PATH, List.of());
            var files = manager.getJavaFileObjectsFromPaths(List.of(Path.of(args[0])));
            var task = (JavacTask)compiler.getTask(null, manager, errors,
                List.of("-source","17","-target","17","-proc:none","-implicit:none"), null, files);
            var units = new ArrayList<CompilationUnitTree>();
            task.parse().forEach(units::add);
            task.analyze();
            var rejected = errors.getDiagnostics().stream().anyMatch(d -> d.getKind()==Diagnostic.Kind.ERROR);
            if (rejected) {
                System.out.println("REJECTED");
                return;
            }
            if (units.size()!=1) throw new IOException("Unexpected source inventory");
            var unit=units.get(0);
            var trees=Trees.instance(task);
            var positions=trees.getSourcePositions();
            var records=new ArrayList<String>();
            var sourceLength=Files.size(Path.of(args[0]));
            new TreePathScanner<Void,Void>() {
                long start(Tree node){return positions.getStartPosition(unit,node);}
                long end(Tree node){return positions.getEndPosition(unit,node);}
                boolean present(Tree node){return start(node)>=0 && end(node)>start(node) && end(node)<=sourceLength;}
                String encode(String text){
                    if (!text.matches("[A-Za-z0-9_.$(),<>\\[\\] ?]+") || text.length()>200) throw new IllegalStateException("Unsupported binding identifier");
                    return text;
                }
                void emit(String... parts){
                    if(records.size()>=128)throw new IllegalStateException("Binding inventory exceeded");
                    records.add(String.join("\t",parts));
                }
                ExecutableElement method(TreePath path){
                    for(var p=path;p!=null;p=p.getParentPath())
                        if(p.getLeaf() instanceof MethodTree && trees.getElement(p) instanceof ExecutableElement m)return m;
                    throw new IllegalStateException("Missing enclosing method");
                }
                long declaration(ExecutableElement target){
                    var path=trees.getPath(target);
                    if(path==null||path.getCompilationUnit()!=unit||!present(path.getLeaf()))throw new IllegalStateException("External or synthetic target");
                    return start(path.getLeaf());
                }
                String signature(ExecutableElement method){return encode(method.asType().toString());}
                @Override public Void visitMethod(MethodTree node,Void unused){
                    if(!present(node))return null; // compiler-generated constructor
                    if(!(trees.getElement(getCurrentPath()) instanceof ExecutableElement m)||!m.getModifiers().contains(Modifier.STATIC))throw new IllegalStateException("Unresolved or non-static method");
                    emit("METHOD",Long.toString(start(node)),Long.toString(end(node)),encode(m.getSimpleName().toString()),signature(m));
                    return super.visitMethod(node,unused);
                }
                @Override public Void visitVariable(VariableTree node,Void unused){
                    if(!present(node))return null;
                    if(!(trees.getElement(getCurrentPath()) instanceof VariableElement v))throw new IllegalStateException("Unresolved variable");
                    if(!Set.of(ElementKind.PARAMETER,ElementKind.LOCAL_VARIABLE).contains(v.getKind()))throw new IllegalStateException("Unsupported variable kind");
                    emit("VARIABLE",Long.toString(start(node)),Long.toString(end(node)),Long.toString(declaration(method(getCurrentPath()))),
                        encode(v.getKind().name()),encode(v.getSimpleName().toString()),encode(v.asType().toString()));
                    return super.visitVariable(node,unused);
                }
                @Override public Void visitMethodInvocation(MethodInvocationTree node,Void unused){
                    if(!present(node))return null;
                    if(!(trees.getElement(getCurrentPath()) instanceof ExecutableElement target))throw new IllegalStateException("Unresolved call");
                    emit("CALL",Long.toString(start(node)),Long.toString(end(node)),Long.toString(declaration(method(getCurrentPath()))),
                        Long.toString(declaration(target)),encode(target.getSimpleName().toString()),signature(target),encode(trees.getTypeMirror(getCurrentPath()).toString()));
                    return super.visitMethodInvocation(node,unused);
                }
            }.scan(unit,null);
            System.out.println("BINDINGS");
            for(var record:records)System.out.println(record);
        }
    }
}
