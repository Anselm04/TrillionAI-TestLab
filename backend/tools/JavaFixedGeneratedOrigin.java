import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.tools.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public final class JavaFixedGeneratedOrigin {
 static final String SOURCE="public final class Fixture { static long transform(long x) { return (x + 2L) * 3L; } }\n";
 static void require(boolean ok){if(!ok)throw new IllegalStateException("Fixed generated Java origin not confirmed");}
 record Span(long start,long end){String json(){return "["+start+","+end+"]";}}
 static Span span(Trees trees,CompilationUnitTree unit,Tree node){
  return new Span(trees.getSourcePositions().getStartPosition(unit,node),trees.getSourcePositions().getEndPosition(unit,node));
 }
 record Native(CompilationUnitTree unit,Trees trees,StandardJavaFileManager fm){}
 static Native open(Path path) throws Exception{
  var compiler=ToolProvider.getSystemJavaCompiler();require(compiler!=null);
  var diagnostics=new DiagnosticCollector<JavaFileObject>();
  var fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,null);
  fm.setLocationFromPaths(StandardLocation.CLASS_PATH,List.of());
  fm.setLocationFromPaths(StandardLocation.SOURCE_PATH,List.of());
  var task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none","--release","17"),null,fm.getJavaFileObjectsFromPaths(List.of(path)));
  var parsed=task.parse().iterator();require(parsed.hasNext());var unit=parsed.next();require(!parsed.hasNext());
  task.analyze();require(diagnostics.getDiagnostics().stream().noneMatch(d->d.getKind()==Diagnostic.Kind.ERROR));
  // All attribution objects are used only for this fixed probe invocation.
  return new Native(unit,Trees.instance(task),fm);
 }
 static String sha(String text)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));}
 public static void main(String[] args)throws Exception{
  require(args.length==2);
  var original=Path.of(args[0]);var destination=Path.of(args[1]);
  require(Files.readString(original).equals(SOURCE)&&!Files.exists(destination));
  var input=open(original);var origins=new ArrayList<Span>();
  new TreePathScanner<Void,Void>(){
   @Override public Void visitLiteral(LiteralTree node,Void p){
    if(node.getValue() instanceof Long v&&v==2L)origins.add(span(input.trees,input.unit,node));
    return super.visitLiteral(node,p);
   }
  }.scan(input.unit,null);
  input.fm.close();require(origins.size()==1);var origin=origins.get(0);require(SOURCE.substring((int)origin.start,(int)origin.end).equals("2L"));
  var replaced=SOURCE.substring(0,(int)origin.start)+"generatedOffset()"+SOURCE.substring((int)origin.end);
  int closing=replaced.lastIndexOf('}');require(closing>origin.end);
  String text=replaced.substring(0,closing)+"static long generatedOffset(){return 2L;} "+replaced.substring(closing);
  Files.writeString(destination,text,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE);
  var generated=open(destination);var helperSpans=new ArrayList<Span>();var callSpans=new ArrayList<Span>();var declarations=new ArrayList<Element>();var calls=new ArrayList<Element>();
  new TreePathScanner<Void,Void>(){
   @Override public Void visitMethod(MethodTree node,Void p){
    if(node.getName().contentEquals("generatedOffset")){helperSpans.add(span(generated.trees,generated.unit,node));declarations.add(generated.trees.getElement(getCurrentPath()));}
    return super.visitMethod(node,p);
   }
   @Override public Void visitMethodInvocation(MethodInvocationTree node,Void p){
    if(node.getMethodSelect().toString().equals("generatedOffset")){
     require(node.getArguments().isEmpty()&&generated.trees.getTypeMirror(getCurrentPath()).toString().equals("long"));
     callSpans.add(span(generated.trees,generated.unit,node));calls.add(generated.trees.getElement(getCurrentPath()));
    }
    return super.visitMethodInvocation(node,p);
   }
  }.scan(generated.unit,null);
  generated.fm.close();require(helperSpans.size()==1&&callSpans.size()==1&&declarations.size()==1&&calls.size()==1&&declarations.get(0) instanceof ExecutableElement&&declarations.get(0).equals(calls.get(0)));
  var call=callSpans.get(0);var helper=helperSpans.get(0);require(call.start==origin.start&&text.substring((int)call.start,(int)call.end).equals("generatedOffset()")&&helper.start==closing);
  var mutation=new Span(origin.start+1,origin.end+1);require(!SOURCE.substring((int)mutation.start,(int)mutation.end).equals("2L"));
  System.out.println("{\"originalSpan\":"+origin.json()+",\"generatedCallSpan\":"+call.json()+",\"generatedHelperSpan\":"+helper.json()+",\"mutationSpan\":"+mutation.json()+",\"generatedSha256\":\""+sha(text)+"\",\"nativeType\":\"long\",\"helperBinding\":\"generatedOffset\"}");
 }
}
