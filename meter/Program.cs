using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Diagnostics.Tracing.Parsers;
using System.Collections.Generic;
class Meter {
  record Key(int pid,string proto,string ip,int port,int local);
  static Dictionary<Key,long[]> acc=new();
  static object gate=new();
  static void Add(int pid,string proto,bool send,DateTime when,IPAddress src,int sp,IPAddress dst,int dp,int size){
    if(pid<=0 || size<=0) return;
    // Kernel TCP receive events already express the remote address as daddr.
    // UDP receive events express it as saddr.
    bool remoteDst=send || proto=="TCP";
    var addr=remoteDst?dst:src;
    if(IPAddress.IsLoopback(addr))return;
    var k=new Key(pid,proto,addr.ToString(),remoteDst?dp:sp,remoteDst?sp:dp);
    lock(gate){
      if(!acc.TryGetValue(k,out var a)) acc[k]=a=new long[4];
      a[send?0:1]+=size;
      var ts=new DateTimeOffset(when).ToUnixTimeMilliseconds();
      if(send && (a[2]==0 || a[2]>ts))a[2]=ts;
      if(ts>a[3])a[3]=ts;
    }
  }
  static int Main(string[] args){
    if(args.Length!=1 || !int.TryParse(args[0],out var owner))return 1;
    using var parent=Process.GetProcessById(owner);
    if(!parent.ProcessName.StartsWith("python"))return 2;
    using var mutex=new Mutex(true,@"Local\TracePortMeter",out var fresh);
    if(!fresh)return 3;
    var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"TracePort");
    var disabled=Path.Combine(root,"meter.disabled");
    if(File.Exists(disabled))return 5;
    var file=Path.Combine(root,$"meter-{owner}-{Guid.NewGuid()}.jsonl");
    using var stream=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete);
    using var writer=new StreamWriter(stream){AutoFlush=true};
    try {
      using var session=new TraceEventSession("TracePortNet-"+owner);
      session.StopOnDispose=true;
      session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
      var source=session.Source;
      var p=source.Kernel;
      p.TcpIpSend+=d=>Add(d.ProcessID,"TCP",true,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.TcpIpRecv+=d=>Add(d.ProcessID,"TCP",false,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.TcpIpSendIPV6+=d=>Add(d.ProcessID,"TCP",true,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.TcpIpRecvIPV6+=d=>Add(d.ProcessID,"TCP",false,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.UdpIpSend+=d=>Add(d.ProcessID,"UDP",true,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.UdpIpRecv+=d=>Add(d.ProcessID,"UDP",false,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.UdpIpSendIPV6+=d=>Add(d.ProcessID,"UDP",true,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      p.UdpIpRecvIPV6+=d=>Add(d.ProcessID,"UDP",false,d.TimeStamp,d.saddr,d.sport,d.daddr,d.dport,d.size);
      
      var read=Task.Run(()=>source.Process());
      while(!parent.WaitForExit(1000) && !read.IsCompleted && !File.Exists(disabled)){
        Dictionary<Key,long[]> batch;
        lock(gate){batch=acc;acc=new();}
        if(stream.Position>8388608){stream.Position=0;stream.SetLength(0);}
        writer.WriteLine(JsonSerializer.Serialize(new {ts=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),lost=session.EventsLost,
           data=batch.Select(x=>new object[]{x.Key.pid,x.Key.proto,x.Key.ip,x.Key.port,x.Key.local,x.Value[0],x.Value[1],x.Value[2],x.Value[3]})}));
      }
      session.Stop();
      read.Wait(2500);
    }catch(Exception ex){writer.WriteLine(JsonSerializer.Serialize(new {error=ex.GetType().Name,code=ex.HResult,why=ex.Message,site=ex.TargetSite?.Name}));return 4;}
    return 0;
  }
}


