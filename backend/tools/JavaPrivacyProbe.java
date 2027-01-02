import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.lang.model.util.Types;
import javax.tools.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class JavaPrivacyProbe {
 static class Refusal extends RuntimeException { Refusal(String s){super(s);} }
 record Span(long start,long end){String encoded(){return start+":"+end;}}
 record Value(boolean sensitive,List<Span> trail){}
 record Flow(String sink,int index,Value value,boolean authorized,Span call,Span argument,Span declaration){}
 static final String NAME="[A-Za-z_$][A-Za-z0-9_$]{0,63}";
 static Refusal refused(){return new Refusal("OUTSIDE_CLOSED_JAVA_FLOW");}
 static class Review {
  final String source; final CompilationUnitTree unit; final Trees trees;final SourcePositions pos;final Types types;final TypeMirror stringType;
  final Map<ExecutableElement,MethodTree> functions=new HashMap<>();final Map<String,ExecutableElement> names=new HashMap<>();final Map<ExecutableElement,Boolean> sinks=new HashMap<>();
  final Set<ExecutableElement> active=new HashSet<>();final List<Flow> flows=new ArrayList<>();int steps=0;
  Review(String s,CompilationUnitTree u,JavacTask t){source=s;unit=u;trees=Trees.instance(t);pos=trees.getSourcePositions();types=t.getTypes();stringType=t.getElements().getTypeElement("java.lang.String").asType();}
  TreePath path(Tree n){TreePath p=TreePath.getPath(unit,n);if(p==null)throw refused();return p;}
  Span span(Tree n){long a=pos.getStartPosition(unit,n),b=pos.getEndPosition(unit,n);if(a<0||b<=a||b>source.length())throw refused();return new Span(a,b);}
  boolean isString(TypeMirror t){return t!=null&&types.isSameType(t,stringType);}
  Value add(Value v,Tree n){var list=new ArrayList<>(v.trail());list.add(span(n));if(list.size()>32)list=new ArrayList<>(list.subList(list.size()-32,list.size()));return new Value(v.sensitive(),list);}
  Value join(Value a,Value b,Tree n){var list=new ArrayList<>(a.trail());list.addAll(b.trail());return add(new Value(a.sensitive()||b.sensitive(),list),n);}
  void enroll(List<MethodTree> declared){
   if(declared.size()>32||declared.isEmpty())throw refused();
   for(var m:declared){
    var e=trees.getElement(path(m));if(!(e instanceof ExecutableElement x)||!m.getName().toString().matches(NAME)||m.getBody()==null||!m.getModifiers().getFlags().contains(Modifier.STATIC)||m.getModifiers().getFlags().stream().anyMatch(f->!Set.of(Modifier.STATIC,Modifier.PUBLIC,Modifier.PRIVATE,Modifier.PROTECTED,Modifier.FINAL).contains(f))||!m.getTypeParameters().isEmpty()||!m.getThrows().isEmpty()||m.getReceiverParameter()!=null||x.isVarArgs()||x.getParameters().size()>16||x.getParameters().stream().anyMatch(p->!isString(p.asType()))||(!isString(x.getReturnType())&&x.getReturnType().getKind()!=TypeKind.VOID)||names.put(m.getName().toString(),x)!=null)throw refused();
    functions.put(x,m);
   }
  }
  Value run(ExecutableElement f,List<Value> args){
   if(active.size()>=8||!active.add(f)||args.size()!=f.getParameters().size())throw refused();
   try{
    MethodTree m=functions.get(f);Map<Element,Value> values=new HashMap<>();
    for(int i=0;i<args.size();i++)values.put(f.getParameters().get(i),add(args.get(i),m.getParameters().get(i)));
    for(var statement:m.getBody().getStatements()){
     if(statement instanceof VariableTree d){
      var e=trees.getElement(path(d));if(!(e instanceof VariableElement v)||!isString(v.asType())||d.getInitializer()==null||values.containsKey(e))throw refused();
      values.put(e,add(expression(d.getInitializer(),values),d));
     }else if(statement instanceof ExpressionStatementTree st&&st.getExpression() instanceof MethodInvocationTree){expression(st.getExpression(),values);}
     else if(statement instanceof ReturnTree ret){return ret.getExpression()==null?new Value(false,List.of()):expression(ret.getExpression(),values);}
     else throw refused();
    }
    return new Value(false,List.of());
   }finally{active.remove(f);}
  }
  Value expression(ExpressionTree e,Map<Element,Value> values){
   if(++steps>8192)throw refused();
   if(e instanceof ParenthesizedTree p)return expression(p.getExpression(),values);
   if(e instanceof LiteralTree l&&l.getValue() instanceof String)return new Value(false,List.of(span(e)));
   if(e instanceof IdentifierTree){var v=values.get(trees.getElement(path(e)));if(v==null)throw refused();return add(v,e);}
   if(e instanceof BinaryTree b&&b.getKind()==Tree.Kind.PLUS&&isString(trees.getTypeMirror(path(e))))return join(expression(b.getLeftOperand(),values),expression(b.getRightOperand(),values),e);
   if(e instanceof MethodInvocationTree call&&call.getMethodSelect() instanceof IdentifierTree&&call.getTypeArguments().isEmpty()){
    var target=trees.getElement(path(call));if(!(target instanceof ExecutableElement x)||!functions.containsKey(x)||call.getArguments().size()!=x.getParameters().size())throw refused();
    List<Value> args=new ArrayList<>();for(var arg:call.getArguments())args.add(expression(arg,values));
    if(sinks.containsKey(x)){
     if(x.getReturnType().getKind()!=TypeKind.VOID||flows.size()+args.size()>128)throw refused();
     for(int i=0;i<args.size();i++)flows.add(new Flow(x.getSimpleName().toString(),i,args.get(i),sinks.get(x),span(call),span(call.getArguments().get(i)),span(functions.get(x))));
     return new Value(false,List.of());
    }
    return add(run(x,args),e);
   }
   throw refused();
  }
 }
 static void run(Path file,Path empty,String entry,String sensitive,String sinks)throws Exception{
  String s=Files.readString(file,StandardCharsets.UTF_8);
  if(s.isEmpty()||s.length()>32768||!s.matches("[\\x09\\x0a\\x0d\\x20-\\x7e]+")||s.contains("\\")||s.contains("@")||!entry.matches(NAME))throw refused();
  int nesting=0;for(char c:s.toCharArray()){if(c=='('||c=='{'||c=='['){if(++nesting>64)throw refused();}else if(c==')'||c=='}'||c==']')nesting=Math.max(0,nesting-1);}
  JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();DiagnosticCollector<JavaFileObject> ds=new DiagnosticCollector<>();
  try(StandardJavaFileManager fm=compiler.getStandardFileManager(ds,null,StandardCharsets.UTF_8)){
   var task=(JavacTask)compiler.getTask(null,fm,ds,List.of("-proc:none","-implicit:none","-classpath",empty.toString(),"-sourcepath",empty.toString(),"--release","21"),null,fm.getJavaFileObjects(file));
   var units=task.parse().iterator();if(!units.hasNext())throw refused();var unit=units.next();
   if(units.hasNext()||unit.getModule()!=null||!unit.getImports().isEmpty()||unit.getTypeDecls().size()!=1||!(unit.getTypeDecls().getFirst() instanceof ClassTree cls)||cls.getKind()!=Tree.Kind.CLASS||cls.getExtendsClause()!=null||!cls.getImplementsClause().isEmpty()||!cls.getTypeParameters().isEmpty())throw refused();
   List<MethodTree> declared=new ArrayList<>();for(var m:cls.getMembers()){if(!(m instanceof MethodTree mt)||mt.getReturnType()==null)throw refused();declared.add(mt);}
   task.analyze();
   if(ds.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)){System.out.println("TYPE_ERRORS\tCLOSED_FLOW_TYPECHECK_REJECTED");return;}
   Review review=new Review(s,unit,task);review.enroll(declared);ExecutableElement fn=review.names.get(entry);if(fn==null)throw refused();
   var sensitiveParams=new HashSet<Integer>();for(String i:sensitive.split(",",-1)){int n=Integer.parseInt(i);if(n<0||n>=fn.getParameters().size()||!sensitiveParams.add(n))throw refused();}
   if(sensitiveParams.isEmpty()||sensitiveParams.size()>16)throw refused();
   for(String sink:sinks.split(",",-1)){String[] p=sink.split(":",-1);if(p.length!=2||!p[0].matches(NAME)||!Set.of("true","false").contains(p[1]))throw refused();var target=review.names.get(p[0]);if(target==null||target.equals(fn)||target.getParameters().isEmpty()||review.sinks.put(target,Boolean.valueOf(p[1]))!=null)throw refused();}
   if(review.sinks.isEmpty()||review.sinks.size()>16)throw refused();
   List<Value> args=new ArrayList<>();for(int i=0;i<fn.getParameters().size();i++)args.add(new Value(sensitiveParams.contains(i),List.of()));
   review.run(fn,args);if(review.flows.isEmpty())throw new Refusal("NO_DECLARED_SINK_OBSERVED");
   boolean leak=review.flows.stream().anyMatch(f->f.value().sensitive()&&!f.authorized());
   System.out.println(leak?"LEAK_OBSERVED":"SCOPED_FLOW_RECORDED");
   for(Flow f:review.flows){String origin=f.value().sensitive()?"SENSITIVE":"PUBLIC",classification=!f.value().sensitive()?"PUBLIC":f.authorized()?"AUTHORIZED":"LEAK";
    System.out.printf("%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s%n",f.sink(),f.index(),origin,classification,f.authorized(),f.call().encoded(),f.argument().encoded(),f.declaration().encoded(),String.join(",",f.value().trail().stream().map(Span::encoded).toList()));
   }
  }
 }
 public static void main(String[] args){try{if(args.length!=5)throw refused();run(Path.of(args[0]),Path.of(args[1]),args[2],args[3],args[4]);}catch(Refusal e){System.out.println("BLOCKED\t"+e.getMessage());}catch(Exception e){System.out.println("BLOCKED\tJAVA_FLOW_OBSERVATION_UNCONFIRMED");}}
}
