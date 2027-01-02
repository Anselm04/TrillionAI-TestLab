import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.tools.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class JavaSecurityProbe {
 static class Refusal extends RuntimeException { Refusal(String s){super(s);} }
 record Finding(String rule,String api,long start,long end){}
 static class Review extends TreePathScanner<Void,Void> {
  final String source;final CompilationUnitTree unit;final Trees trees;final SourcePositions pos;
  final List<Finding> findings=new ArrayList<>();int visited=0;
  Review(String s,CompilationUnitTree u,Trees t){source=s;unit=u;trees=t;pos=t.getSourcePositions();}
  @Override public Void scan(Tree node,Void unused){if(node!=null&&++visited>20000)throw new Refusal("JAVA_SECURITY_AST_BUDGET");return super.scan(node,unused);}
  String api(TreePath p){
   Element e=trees.getElement(p);
   if(!(e instanceof ExecutableElement m)||!(m.getEnclosingElement() instanceof TypeElement owner))return null;
   return owner.getQualifiedName().toString()+"."+m.getSimpleName().toString();
  }
  String constant(ExpressionTree e){
   while(e instanceof ParenthesizedTree p)e=p.getExpression();
   if(e instanceof LiteralTree l&&l.getValue() instanceof String s)return s;
   var p=TreePath.getPath(unit,e);Element element=p==null?null:trees.getElement(p);
   if(element instanceof VariableElement v&&v.getConstantValue() instanceof String s)return s;
   return null;
  }
  void add(String rule,String api,Tree e){
   if(findings.size()>=127)throw new Refusal("JAVA_SECURITY_FINDING_BUDGET");
   long a=pos.getStartPosition(unit,e),b=pos.getEndPosition(unit,e);
   if(a<0||b<=a||b>source.length())throw new Refusal("JAVA_SECURITY_RANGE_UNCONFIRMED");
   findings.add(new Finding(rule,api,a,b));
  }
  boolean pathLiteral(ExpressionTree arg){
   if(!(arg instanceof MethodInvocationTree call))return false;
   var p=TreePath.getPath(unit,call);String api=p==null?null:api(p);
   if(api==null||!Set.of("java.nio.file.Path.of","java.nio.file.Paths.get").contains(api)||call.getArguments().isEmpty())return false;
   return call.getArguments().stream().allMatch(e->constant(e)!=null);
  }
  boolean enrolled(String api){return api!=null&&Set.of("java.lang.Runtime.exec","java.lang.ProcessBuilder.<init>","java.sql.Statement.execute","java.sql.Statement.executeQuery","java.sql.Statement.executeUpdate","java.sql.Connection.prepareStatement","java.nio.file.Files.readString","java.nio.file.Files.readAllBytes","java.security.MessageDigest.getInstance","javax.crypto.Cipher.getInstance","java.io.ObjectInputStream.readObject","java.net.URL.openConnection").contains(api);}
  void call(String api,List<? extends ExpressionTree> args,Tree whole){
   if(!enrolled(api))return;
   if(api.equals("java.lang.ProcessBuilder.<init>")){
    if(!args.isEmpty()){String executable=constant(args.get(0));if(executable==null)add("DYNAMIC_PROCESS_EXECUTABLE_REVIEW",api,args.get(0));
     else if(Set.of("sh","bash","/bin/sh","/bin/bash").contains(executable)&&args.size()>1){
      var flag=constant(args.get(1));if(flag==null)add("UNRESOLVED_SHELL_ARGUMENT_REVIEW",api,args.get(1));else if(flag.equals("-c")&&args.size()>2&&constant(args.get(2))==null)add("DYNAMIC_SHELL_COMMAND_REVIEW",api,args.get(2));
     }
    }return;
   }
   if(api.equals("java.lang.Runtime.exec")){if(!args.isEmpty()&&constant(args.get(0))==null)add("DYNAMIC_RUNTIME_COMMAND_REVIEW",api,args.get(0));return;}
   if(api.startsWith("java.sql.")&&!args.isEmpty()){if(constant(args.get(0))==null)add("DYNAMIC_SQL_TEXT_REVIEW",api,args.get(0));return;}
   if(api.startsWith("java.nio.file.Files.")&&!args.isEmpty()){if(!pathLiteral(args.get(0)))add("DYNAMIC_FILE_PATH_REVIEW",api,args.get(0));return;}
   if(api.equals("java.security.MessageDigest.getInstance")&&!args.isEmpty()){
    String c=constant(args.get(0));if(c==null)add("DYNAMIC_DIGEST_ALGORITHM_REVIEW",api,args.get(0));
    else if(Set.of("MD5","SHA-1","SHA1").contains(c.toUpperCase(Locale.ROOT)))add("WEAK_DIGEST_API_REVIEW",api,args.get(0));return;
   }
   if(api.equals("javax.crypto.Cipher.getInstance")&&!args.isEmpty()){
    String c=constant(args.get(0));if(c==null)add("DYNAMIC_CIPHER_TRANSFORMATION_REVIEW",api,args.get(0));
    else {String u=c.toUpperCase(Locale.ROOT);if(u.contains("/ECB/")||u.equals("DES")||u.startsWith("DES/")||u.equals("DESEDE")||u.startsWith("DESEDE/"))add("WEAK_CIPHER_TRANSFORMATION_REVIEW",api,args.get(0));else if(!u.contains("/"))add("UNSPECIFIED_CIPHER_MODE_REVIEW",api,args.get(0));}return;
   }
   if(api.equals("java.io.ObjectInputStream.readObject"))add("DESERIALIZATION_API_REVIEW",api,whole);
   if(api.equals("java.net.URL.openConnection"))add("OUTBOUND_CONNECTION_API_REVIEW",api,whole);
  }
  @Override public Void visitMethodInvocation(MethodInvocationTree n,Void unused){call(api(getCurrentPath()),n.getArguments(),n);return super.visitMethodInvocation(n,unused);}
  @Override public Void visitNewClass(NewClassTree n,Void unused){call(api(getCurrentPath()),n.getArguments(),n);return super.visitNewClass(n,unused);}
  @Override public Void visitMemberReference(MemberReferenceTree n,Void unused){String api=api(getCurrentPath());if(enrolled(api))add("INDIRECT_ENROLLED_API_REVIEW",api,n);return super.visitMemberReference(n,unused);}
 }
 static void run(Path file,Path empty)throws Exception{
  String s=Files.readString(file,StandardCharsets.UTF_8);
  if(s.isEmpty()||s.length()>32768||!s.matches("[\\x09\\x0a\\x0d\\x20-\\x7e]+")||s.contains("\\")||s.contains("@"))throw new Refusal("OUTSIDE_CLOSED_JAVA_SECURITY_SOURCE");
  int nesting=0;for(char c:s.toCharArray()){if(c=='('||c=='{'||c=='['){if(++nesting>64)throw new Refusal("JAVA_SECURITY_AST_BUDGET");}else if(c==')'||c=='}'||c==']')nesting=Math.max(0,nesting-1);}
  JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();DiagnosticCollector<JavaFileObject> ds=new DiagnosticCollector<>();
  try(StandardJavaFileManager fm=compiler.getStandardFileManager(ds,null,StandardCharsets.UTF_8)){
   var task=(JavacTask)compiler.getTask(null,fm,ds,List.of("-proc:none","-implicit:none","-classpath",empty.toString(),"-sourcepath",empty.toString(),"--release","21"),null,fm.getJavaFileObjects(file));
   var units=task.parse().iterator();if(!units.hasNext())throw new Refusal("JAVA_SECURITY_PARSER_REJECTED");var unit=units.next();if(units.hasNext()||unit.getModule()!=null)throw new Refusal("OUTSIDE_CLOSED_JAVA_SECURITY_SOURCE");
   for(var i:unit.getImports()){String imported=i.getQualifiedIdentifier().toString();if(!imported.startsWith("java.")&&!imported.startsWith("javax.crypto."))throw new Refusal("OUTSIDE_ENROLLED_JDK_IMPORTS");}
   task.analyze();
   if(ds.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)){System.out.println("TYPE_ERRORS\tJAVA_SECURITY_TYPECHECK_REJECTED");return;}
   var review=new Review(s,unit,Trees.instance(task));review.scan(unit,null);
   review.findings.sort(Comparator.comparingLong(Finding::start).thenComparingLong(Finding::end).thenComparing(Finding::rule));
   System.out.println("OBSERVED");for(var f:review.findings)System.out.printf("%s\t%s\t%d\t%d%n",f.rule(),f.api(),f.start(),f.end());
  }
 }
 public static void main(String[] args){
  try{if(args.length!=2)throw new Refusal("INVALID_SECURITY_REQUEST");run(Path.of(args[0]),Path.of(args[1]));}
  catch(Refusal e){System.out.println("BLOCKED\t"+e.getMessage());}
  catch(Exception e){System.out.println("BLOCKED\tJAVA_SECURITY_OBSERVATION_UNCONFIRMED");}
 }
}
