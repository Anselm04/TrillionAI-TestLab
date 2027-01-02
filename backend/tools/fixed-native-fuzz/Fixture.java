import java.util.*;
public final class Fixture {
 static final SortedSet<String> covered=new TreeSet<>();
 static void hit(int id){covered.add(String.format(Locale.ROOT,"J:%02d",id));}
 static String reject(int id,String name){hit(id);return "[\""+name+"\"]";}
 static String decode(int[] a){
  hit(1);
  if(a.length<4)return reject(2,"SHORT");hit(3);
  if(a[0]!=81)return reject(4,"MAGIC");hit(5);
  if(a[1]!=1&&a[1]!=2)return reject(6,"VERSION");hit(7);
  if(a[2]>12)return reject(8,"SIZE");hit(9);
  if(a.length!=a[2]+4)return reject(10,"LENGTH");hit(11);
  int checksum=0;for(int i=0;i<a.length-1;i++){hit(12);checksum=(checksum+a[i])%256;}
  if(checksum!=a[a.length-1])return reject(13,"CHECKSUM");hit(14);
  if(a[1]==1){
   hit(15);if(a[2]==0)return reject(16,"EMPTY");
   int total=0;for(int i=3;i<a.length-1;i++){hit(17);total+=a[i];}
   hit(18);return "[\"TOTAL\","+total+"]";
  }
  hit(19);if(a[2]%2!=0)return reject(20,"PAIR_LENGTH");
  int total=0;for(int i=3;i<a.length-1;i+=2){hit(21);if(a[i]==0)return reject(22,"ZERO_WEIGHT");total+=a[i]*a[i+1];}
  hit(23);return "[\"WEIGHTED\","+total+"]";
 }
 public static void main(String[] args){
  if(args.length!=1||args[0].length()>48||args[0].length()%2!=0||!args[0].matches("[0-9a-f]*"))throw new IllegalArgumentException();
  int[] data=new int[args[0].length()/2];for(int i=0;i<data.length;i++)data[i]=Integer.parseInt(args[0].substring(i*2,i*2+2),16);
  String value=decode(data),ranges=String.join("\",\"",covered);
  System.out.println("{\"ranges\":[\""+ranges+"\"],\"value\":"+value+"}");
 }
}
