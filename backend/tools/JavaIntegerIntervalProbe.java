import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.Element;
import javax.lang.model.element.Modifier;
import javax.lang.model.type.TypeKind;
import javax.tools.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class JavaIntegerIntervalProbe {
 static final long SAFE=9007199254740991L;
 static final String ID="[A-Za-z_][A-Za-z0-9_]{0,63}";
 static class Refusal extends Exception {Refusal(String reason){super(reason);}}
 static void refuse(String reason)throws Refusal{throw new Refusal(reason);}
 static class Normalizer {
  final String source;final CompilationUnitTree unit;final Trees trees;final SourcePositions positions;
  final Map<Element,String> elements=new IdentityHashMap<>();
  final Map<String,String> symbols=new LinkedHashMap<>(),params=new LinkedHashMap<>();
  final List<String> lines=new ArrayList<>(),ranges=new ArrayList<>();
  int steps=0;
  Normalizer(String s,CompilationUnitTree u,Trees t){source=s;unit=u;trees=t;positions=t.getSourcePositions();}
  TreePath path(Tree node){return TreePath.getPath(unit,node);}
  boolean longType(Tree node){var p=path(node);return p!=null&&trees.getTypeMirror(p)!=null&&trees.getTypeMirror(p).getKind()==TypeKind.LONG;}
  int bytes(int position){return source.substring(0,position).getBytes(StandardCharsets.UTF_8).length;}
  void emit(String text,Tree node)throws Refusal{
   if(lines.size()>=512)refuse("NORMALIZATION_BUDGET");
   if(node!=null){long a=positions.getStartPosition(unit,node),b=positions.getEndPosition(unit,node);if(a<0||b<=a||b>source.length())refuse("SOURCE_RANGE_UNCONFIRMED");ranges.add("R\t"+lines.size()+"\t"+bytes((int)a)+"\t"+bytes((int)b));}
   lines.add(text);
  }
  String bind(VariableTree v)throws Refusal{
   String name=v.getName().toString();var p=path(v);Element element=p==null?null:trees.getElement(p);
   if(element==null||element.asType().getKind()!=TypeKind.LONG||!name.matches(ID)||name.equals("_")||symbols.containsKey(name)||elements.containsKey(element)||symbols.size()>=128||!v.getModifiers().getFlags().isEmpty()||!v.getModifiers().getAnnotations().isEmpty())refuse("UNSUPPORTED_SYMBOL");
   String g="v"+symbols.size();symbols.put(name,g);elements.put(element,g);return g;
  }
  String variable(ExpressionTree e){
   if(e instanceof ParenthesizedTree p)return variable(p.getExpression());
   if(!(e instanceof IdentifierTree i)||!longType(e))return null;
   var p=path(i);return p==null?null:elements.get(trees.getElement(p));
  }
  Long literal(ExpressionTree e,int depth)throws Refusal{
   if(depth>64)refuse("EXPRESSION_BUDGET");
   if(e instanceof ParenthesizedTree p)return literal(p.getExpression(),depth+1);
   if(e instanceof UnaryTree u&&u.getKind()==Tree.Kind.UNARY_MINUS){Long v=literal(u.getExpression(),depth+1);return v==null?null:-v;}
   if(!(e instanceof LiteralTree l)||!(l.getValue() instanceof Integer||l.getValue() instanceof Long))return null;
   long value=((Number)l.getValue()).longValue();long a=positions.getStartPosition(unit,e),b=positions.getEndPosition(unit,e);
   if(a<0||b<=a||b>source.length())refuse("SOURCE_RANGE_UNCONFIRMED");
   String raw=source.substring((int)a,(int)b);
   if(!raw.matches("(?:0|[1-9][0-9]{0,15})[lL]?")||value<0||value>SAFE)return null;
   return value;
  }
  String expr(ExpressionTree e,int depth)throws Refusal{
   if(++steps>2048||depth>64)refuse("EXPRESSION_BUDGET");
   Long value=literal(e,0);if(value!=null)return value.toString();
   String v=variable(e);if(v!=null)return v;
   if(e instanceof ParenthesizedTree p)return expr(p.getExpression(),depth+1);
   if(e instanceof UnaryTree u&&u.getKind()==Tree.Kind.UNARY_MINUS&&longType(u))return "(-"+expr(u.getExpression(),depth+1)+")";
   if(e instanceof BinaryTree b&&longType(b)){
    String op=switch(b.getKind()){case PLUS->"+";case MINUS->"-";case MULTIPLY->"*";default->null;};
    if(op!=null)return "("+expr(b.getLeftOperand(),depth+1)+op+expr(b.getRightOperand(),depth+1)+")";
   }
   refuse("UNSUPPORTED_INTERVAL_EXPRESSION");return null;
  }
  String condition(ExpressionTree e)throws Refusal{
   while(e instanceof ParenthesizedTree p)e=p.getExpression();
   if(!(e instanceof BinaryTree))refuse("UNSUPPORTED_INTERVAL_CONDITION");
   BinaryTree b=(BinaryTree)e;String g=variable(b.getLeftOperand());Long v=literal(b.getRightOperand(),0);
   String op=switch(b.getKind()){case LESS_THAN->"<";case LESS_THAN_EQUAL->"<=";case GREATER_THAN->">";case GREATER_THAN_EQUAL->">=";case EQUAL_TO->"===";case NOT_EQUAL_TO->"!==";default->null;};
   if(g==null||v==null||op==null)refuse("UNSUPPORTED_INTERVAL_CONDITION");return g+op+v;
  }
  void statements(List<? extends StatementTree> body,int depth,boolean top)throws Refusal{
   if(depth>8)refuse("STATEMENT_NESTING_BUDGET");
   for(int i=0;i<body.size();i++){
    StatementTree n=body.get(i);if(++steps>2048)refuse("AST_BUDGET");
    if(n instanceof VariableTree v&&top&&v.getInitializer()!=null){String rhs=expr(v.getInitializer(),0),g=bind(v);emit("let "+g+"="+rhs+";",v);}
    else if(n instanceof ExpressionStatementTree s&&s.getExpression() instanceof AssignmentTree a){String g=variable(a.getVariable());if(g==null)refuse("UNBOUND_INTERVAL_SYMBOL");emit(g+"="+expr(a.getExpression(),0)+";",s);}
    else if(n instanceof IfTree b&&b.getThenStatement() instanceof BlockTree yes){
     emit("if("+condition(b.getCondition())+") {",b);statements(yes.getStatements(),depth+1,false);
     if(b.getElseStatement()!=null){if(!(b.getElseStatement() instanceof BlockTree))refuse("UNSUPPORTED_INTERVAL_ELSE");emit("} else {",null);statements(((BlockTree)b.getElseStatement()).getStatements(),depth+1,false);}emit("}",null);
    }else if(n instanceof WhileLoopTree w&&w.getStatement() instanceof BlockTree loop){emit("while("+condition(w.getCondition())+") {",w);statements(loop.getStatements(),depth+1,false);emit("}",null);}
    else if(n instanceof ReturnTree r&&top&&i==body.size()-1&&r.getExpression()!=null){emit("return "+expr(r.getExpression(),0)+";",r);}
    else refuse("UNSUPPORTED_INTERVAL_STATEMENT");
   }
  }
  void run(MethodTree method)throws Refusal{
   List<String> args=new ArrayList<>();for(VariableTree p:method.getParameters()){String g=bind(p);args.add(g);params.put(p.getName().toString(),g);}
   if(args.size()<1||args.size()>16)refuse("UNSUPPORTED_ENTRY_PROFILE");
   emit("function probe("+String.join(",",args)+") {",null);var body=method.getBody().getStatements();if(body.isEmpty()||!(body.get(body.size()-1) instanceof ReturnTree))refuse("FINAL_RETURN_REQUIRED");
   statements(body,0,true);emit("}",null);
   String normal=String.join("\n",lines);if(normal.length()>32768)refuse("NORMALIZATION_BUDGET");
   System.out.println("NORMALIZED");params.forEach((n,g)->System.out.println("P\t"+n+"\t"+g));symbols.forEach((n,g)->System.out.println("S\t"+n+"\t"+g));
   ranges.forEach(System.out::println);System.out.println("CODE\t"+Base64.getEncoder().encodeToString(normal.getBytes(StandardCharsets.UTF_8)));
  }
 }
 static void run(Path file,Path empty)throws Exception{
  String source=Files.readString(file,StandardCharsets.UTF_8);
  if(source.isEmpty()||source.getBytes(StandardCharsets.UTF_8).length>32768||source.contains("\\"))refuse("INVALID_SOURCE_REQUEST");
  JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
  try(StandardJavaFileManager fm=compiler.getStandardFileManager(diagnostics,null,StandardCharsets.UTF_8)){
   var task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none","-implicit:none","-classpath",empty.toString(),"--release","21"),null,fm.getJavaFileObjects(file));
   var units=task.parse().iterator();if(!units.hasNext())refuse("JAVA_PARSER_REJECTED");CompilationUnitTree unit=units.next();
   if(units.hasNext()||unit.getPackageName()!=null||!unit.getImports().isEmpty()||unit.getTypeDecls().size()!=1||!(unit.getTypeDecls().get(0) instanceof ClassTree))refuse("OUTSIDE_CLOSED_SOURCE");
   ClassTree cls=(ClassTree)unit.getTypeDecls().get(0);
   if(cls.getKind()!=Tree.Kind.CLASS||cls.getExtendsClause()!=null||!cls.getImplementsClause().isEmpty()||!cls.getTypeParameters().isEmpty()||!cls.getModifiers().getAnnotations().isEmpty()||cls.getMembers().size()!=1||!(cls.getMembers().get(0) instanceof MethodTree))refuse("OUTSIDE_CLOSED_SOURCE");
   MethodTree method=(MethodTree)cls.getMembers().get(0);
   if(!method.getName().toString().matches(ID)||method.getReturnType()==null||method.getReturnType().getKind()!=Tree.Kind.PRIMITIVE_TYPE||((PrimitiveTypeTree)method.getReturnType()).getPrimitiveTypeKind()!=TypeKind.LONG||
    !method.getTypeParameters().isEmpty()||method.getReceiverParameter()!=null||!method.getThrows().isEmpty()||method.getBody()==null||!method.getModifiers().getFlags().equals(Set.of(Modifier.STATIC))||!method.getModifiers().getAnnotations().isEmpty())refuse("UNSUPPORTED_ENTRY_PROFILE");
   task.analyze();
   if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))refuse("JAVA_TYPE_CHECK_REJECTED");
   new Normalizer(source,unit,Trees.instance(task)).run(method);
  }
 }
 public static void main(String[] args){
  try{if(args.length!=2)refuse("INVALID_SOURCE_REQUEST");run(Path.of(args[0]),Path.of(args[1]));}
  catch(Refusal r){System.out.println("BLOCKED\t"+r.getMessage());}
  catch(Exception e){System.out.println("BLOCKED\tJAVA_NORMALIZATION_UNCONFIRMED");}
 }
}
