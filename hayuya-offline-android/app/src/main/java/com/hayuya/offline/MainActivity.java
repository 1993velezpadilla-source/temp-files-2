package com.hayuya.offline;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.database.Cursor;
import android.widget.*;
import android.view.View;
import android.graphics.Color;
import ai.onnxruntime.*;
import java.io.*;
import java.nio.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

public final class MainActivity extends Activity {
 private final ExecutorService worker=Executors.newSingleThreadExecutor();
 private TextView log;
 private Button importButton,probeButton,ditButton,dinoButton;
 private volatile boolean busy;
 private static final int PICK=42;
 private static final String[][] MODELS={
 {"dinov2_giant_1022_int8.onnx","8429fb4bde0bccf4ed87429cd457f18993bcbc88a090512ea93192c8931c0de2"},
 {"dit_turbo.onnx","c86df6cba75bb91874d521004a650d3d5ac7ce6b2406955e62ca6d54a9b6be7a"},
 {"vae_kv.onnx","e508ca1b332394f0c996fd0157f4f0b4a4f76178e8fcbaa13e3e4a51b9de217e"},
 {"vae_query.onnx","22c85052811c07ebac315b55a2c94a767723105767ed257832167d1a5838f310"}
 };
 private File models(){File d=new File(getFilesDir(),"models");d.mkdirs();return d;}
 private void append(String s){runOnUiThread(()->log.append(s+"\n"));}
 private void work(Runnable r){if(busy)return;busy=true;importButton.setEnabled(false);probeButton.setEnabled(false);ditButton.setEnabled(false);dinoButton.setEnabled(false);
 worker.execute(()->{try{r.run();}catch(Exception|LinkageError e){append("ERROR: "+e);}finally{runOnUiThread(()->{busy=false;importButton.setEnabled(true);probeButton.setEnabled(true);ditButton.setEnabled(true);dinoButton.setEnabled(true);});}});}
 @Override public void onCreate(Bundle state){super.onCreate(state);
  LinearLayout col=new LinearLayout(this);col.setOrientation(1);int p=(int)(24*getResources().getDisplayMetrics().density);col.setPadding(p,p,p,p);col.setBackgroundColor(Color.rgb(15,21,33));
  TextView title=new TextView(this);title.setText("HAYUYA 3D OFFLINE");title.setTextColor(Color.WHITE);title.setTextSize(25);col.addView(title);
  TextView desc=new TextView(this);desc.setText("V0.1.6 · ARM64 CPU compatibility lab\nNo internet permission · No remote server\nGeneration and GLB export not implemented yet.\nPowered by Tencent Hunyuan (Mini Turbo 2.0).");desc.setTextColor(0xffc5cdd9);desc.setTextSize(15);col.addView(desc);
  importButton=new Button(this);importButton.setText("Import any ONNX model(s) from folder");col.addView(importButton);
  probeButton=new Button(this);probeButton.setText("Test CPU models + real VAE inference");col.addView(probeButton);
  ditButton=new Button(this);ditButton.setText("Test DiT Turbo (small CPU probe)");col.addView(ditButton);
  dinoButton=new Button(this);dinoButton.setText("Test DINOv2 image encoder");col.addView(dinoButton);
  ScrollView sc=new ScrollView(this);log=new TextView(this);log.setTextColor(0xffd4e8f9);log.setTextIsSelectable(true);sc.addView(log);col.addView(sc,new LinearLayout.LayoutParams(-1,0,1));
  setContentView(col);append("ABI: "+Arrays.toString(android.os.Build.SUPPORTED_ABIS));append("Available CPU threads: "+Runtime.getRuntime().availableProcessors());
  importButton.setOnClickListener(v->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),PICK));
  probeButton.setOnClickListener(v->work(this::probe));
  ditButton.setOnClickListener(v->work(()->{try{ditSmoke();}catch(Exception|LinkageError e){append("DIT TEST FAILED: "+e);}}));
  dinoButton.setOnClickListener(v->work(()->{try{dinoSmoke();}catch(Exception|LinkageError e){append("DINO TEST FAILED: "+e);}}));
 }
 @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(request==PICK&&result==RESULT_OK&&data!=null&&data.getData()!=null){Uri tree=data.getData();work(()->importModels(tree));}}
 private void importModels(Uri tree){try{
  String root=DocumentsContract.getTreeDocumentId(tree);Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(tree,root);Map<String,String> ids=new HashMap<>();
  try(Cursor c=getContentResolver().query(children,new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null)){
   if(c==null)throw new IOException("Cannot read folder");while(c.moveToNext())ids.put(c.getString(1),c.getString(0));}
  int available=0;for(String[] m:MODELS)if(ids.containsKey(m[0]))available++;
  if(available==0)throw new IOException("No recognized ONNX model files");
  for(String[] m:MODELS){if(!ids.containsKey(m[0]))continue;File dst=new File(models(),m[0]);if(dst.isFile()&&hash(dst).equals(m[1])){append("Already verified "+m[0]);continue;}
   append("Importing "+m[0]);File temp=new File(models(),m[0]+".part");
   try{Uri u=DocumentsContract.buildDocumentUriUsingTree(tree,ids.get(m[0]));
    MessageDigest md=MessageDigest.getInstance("SHA-256");
    try(InputStream in=getContentResolver().openInputStream(u);OutputStream out=new FileOutputStream(temp)){if(in==null)throw new IOException("No input");byte[] b=new byte[1024*1024];int n;while((n=in.read(b))!=-1){out.write(b,0,n);md.update(b,0,n);}}
    if(!hex(md.digest()).equals(m[1]))throw new IOException("SHA-256 mismatch "+m[0]);
    if(!temp.renameTo(dst))throw new IOException("Cannot install "+m[0]);append("Verified "+m[0]);
   }finally{if(temp.exists())temp.delete();}
  }append("Selected files verified. VAE Query alone supports the first inference test.");
 }catch(Exception e){append("IMPORT FAILED: "+e);}}
 private static String hex(byte[] bytes){StringBuilder s=new StringBuilder();for(byte b:bytes)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();}
 private static String hash(File f)throws Exception{MessageDigest m=MessageDigest.getInstance("SHA-256");try(InputStream in=new FileInputStream(f)){byte[] b=new byte[1024*1024];int n;while((n=in.read(b))!=-1)m.update(b,0,n);}return hex(m.digest());}
 private void probe(){int passed=0,missing=0,failed=0;boolean queryPassed=false;for(String[] m:MODELS){
  File f=new File(models(),m[0]);try{
   if(!f.isFile()){missing++;append("NOT IMPORTED: "+m[0]);continue;}
   if(!hash(f).equals(m[1]))throw new IOException("Model integrity failed: "+m[0]);
   append("Opening CPU session: "+m[0]);long start=android.os.SystemClock.elapsedRealtime();
   OrtEnvironment env=OrtEnvironment.getEnvironment();
   try(OrtSession.SessionOptions o=new OrtSession.SessionOptions()){
    o.setIntraOpNumThreads(Math.min(4,Runtime.getRuntime().availableProcessors()));o.setInterOpNumThreads(1);
    o.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT);
    try(OrtSession s=env.createSession(f.getAbsolutePath(),o)){append("Session OK: "+s.getInputNames()+" -> "+s.getOutputNames()+" ("+(android.os.SystemClock.elapsedRealtime()-start)+" ms)");passed++;if(m[0].equals("vae_query.onnx")){querySmoke(env,s);queryPassed=true;}}
   }
  }catch(Exception|LinkageError e){failed++;append("MODEL TEST FAILED "+m[0]+": "+e);}
 }append("CPU sessions opened: "+passed+"/4; not imported: "+missing+"; model test errors: "+failed);
 append("VAE Query inference: "+(queryPassed?"PASS":"NOT PASSED"));
 if(queryPassed&&new File(models(),"vae_kv.onnx").isFile()){try{decoderSmoke();}catch(Exception|LinkageError e){append("VAE CHAIN FAILED: "+e);}}
 else append("VAE chain not tested: import vae_kv.onnx and vae_query.onnx.");
 append("Full image-to-mesh generation not certified.");}
 private void querySmoke(OrtEnvironment env,OrtSession session)throws Exception{
  float[] points=new float[96];for(int i=0;i<points.length;i++)points[i]=-1.01f+2.02f*i/(points.length-1);
  long[] kvShape={1,8,3072,64};
  int kvElements=8*3072*64;
  ShortBuffer k=ByteBuffer.allocateDirect(kvElements*2).order(ByteOrder.nativeOrder()).asShortBuffer();
  ShortBuffer v=ByteBuffer.allocateDirect(kvElements*2).order(ByteOrder.nativeOrder()).asShortBuffer();
  try(OnnxTensor p=OnnxTensor.createTensor(env,FloatBuffer.wrap(points),new long[]{1,32,3});
      OnnxTensor kt=OnnxTensor.createTensor(env,k,kvShape,OnnxJavaType.FLOAT16);
      OnnxTensor vt=OnnxTensor.createTensor(env,v,kvShape,OnnxJavaType.FLOAT16)){
    Map<String,OnnxTensor> feed=new HashMap<>();feed.put("points",p);feed.put("k",kt);feed.put("v",vt);
    float[] reference=null;
    for(int repeat=0;repeat<2;repeat++){
      long t=System.nanoTime();
      try(OrtSession.Result result=session.run(feed)){
        double ms=(System.nanoTime()-t)/1e6;
        Object value=result.get("logits").orElseThrow(()->new IOException("Missing logits")).getValue();
        if(!(value instanceof float[]))throw new IOException("Unexpected logits type");
        float[] values=(float[])value;
        if(values.length!=32)throw new IOException("Unexpected logits count "+values.length);
        for(float x:values)if(!Float.isFinite(x))throw new IOException("Non-finite logits");
        if(reference!=null)for(int i=0;i<values.length;i++)if(Math.abs(reference[i]-values[i])>1e-5f+1e-5f*Math.abs(reference[i]))throw new IOException("Repeatability mismatch");
        reference=values.clone();
        append(String.format(Locale.ROOT,"VAE real inference run %d: %.3f ms, 32 finite logits",repeat+1,ms));
      }
    }
    append("VAE QUERY CPU INFERENCE PASS (synthetic inputs; no generated mesh)");
  }
 }

 private void decoderSmoke()throws Exception{
  File kv=new File(models(),"vae_kv.onnx"),q=new File(models(),"vae_query.onnx");
  if(!hash(kv).equals(MODELS[2][1])||!hash(q).equals(MODELS[3][1]))throw new IOException("Decoder hash mismatch");
  OrtEnvironment env=OrtEnvironment.getEnvironment();
  float[] latents=new float[3072*64];Random rng=new Random(12345L);
  for(int i=0;i<latents.length;i++)latents[i]=(float)rng.nextGaussian();
  float[] points=new float[96];for(int i=0;i<96;i++)points[i]=-1.01f+2.02f*i/95;
  try(OrtSession.SessionOptions o=new OrtSession.SessionOptions()){
   o.setIntraOpNumThreads(Math.min(4,Runtime.getRuntime().availableProcessors()));o.setInterOpNumThreads(1);o.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT);
   append("Running VAE KV with 3,072 synthetic latents");
   long start=System.nanoTime();
   try(OrtSession decoder=env.createSession(kv.getAbsolutePath(),o);
       OnnxTensor z=OnnxTensor.createTensor(env,FloatBuffer.wrap(latents),new long[]{1,3072,64});
       OrtSession.Result cache=decoder.run(Collections.singletonMap("latents",z))){
    OnnxTensor k=(OnnxTensor)cache.get("k").orElseThrow(()->new IOException("Missing k"));
    OnnxTensor v=(OnnxTensor)cache.get("v").orElseThrow(()->new IOException("Missing v"));
    for(OnnxTensor a:new OnnxTensor[]{k,v})if(a.getInfo().type!=OnnxJavaType.FLOAT16||!Arrays.equals(a.getInfo().getShape(),new long[]{1,8,3072,64}))throw new IOException("Invalid KV tensor");
    append(String.format(Locale.ROOT,"VAE KV output: %.3f seconds",(System.nanoTime()-start)/1e9));
    try(OrtSession query=env.createSession(q.getAbsolutePath(),o);
        OnnxTensor p=OnnxTensor.createTensor(env,FloatBuffer.wrap(points),new long[]{1,32,3})){
      Map<String,OnnxTensor> feed=new HashMap<>();feed.put("points",p);feed.put("k",k);feed.put("v",v);
      float[] ref=null;
      for(int i=0;i<2;i++){
       long t=System.nanoTime();
       try(OrtSession.Result result=query.run(feed)){
        float[] vals=(float[])result.get("logits").orElseThrow(()->new IOException("Missing logits")).getValue();
        if(vals.length!=32)throw new IOException("Unexpected logits count");
        for(int j=0;j<vals.length;j++){if(!Float.isFinite(vals[j]))throw new IOException("Non-finite logits");if(ref!=null&&Math.abs(vals[j]-ref[j])>1e-5f+1e-5f*Math.abs(ref[j]))throw new IOException("Repeatability mismatch");}
        ref=vals.clone();append(String.format(Locale.ROOT,"Linked VAE query %d: %.3f ms",i+1,(System.nanoTime()-t)/1e6));
       }
      }
    }
   }
  }
  append("VAE KV + QUERY CPU INFERENCE PASS (synthetic latents; no mesh)");
 }

 private void ditSmoke()throws Exception{
  File f=new File(models(),"dit_turbo.onnx");
  if(!f.isFile()){append("NOT IMPORTED: dit_turbo.onnx");return;}
  if(!hash(f).equals(MODELS[1][1]))throw new IOException("DiT model integrity failed");
  final int L=512,T=64;
  float[] x=new float[L*64];Random rng=new Random(12345L);
  for(int i=0;i<x.length;i++)x[i]=(float)rng.nextGaussian();
  ShortBuffer cond=ByteBuffer.allocateDirect(T*1536*2).order(ByteOrder.nativeOrder()).asShortBuffer();
  for(int i=0;i<T*1536;i++)cond.put(i,(short)(i%2==0?0x3000:0xb000));
  OrtEnvironment env=OrtEnvironment.getEnvironment();
  append("DiT Turbo: 512 synthetic latents, 64 synthetic conditioning tokens, one CPU step (not full generation)");
  long start=System.nanoTime();
  try(OrtSession.SessionOptions o=new OrtSession.SessionOptions()){
   o.setIntraOpNumThreads(Math.min(4,Runtime.getRuntime().availableProcessors()));o.setInterOpNumThreads(1);o.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT);
   try(OrtSession session=env.createSession(f.getAbsolutePath(),o);
       OnnxTensor xt=OnnxTensor.createTensor(env,FloatBuffer.wrap(x),new long[]{1,L,64});
       OnnxTensor tt=OnnxTensor.createTensor(env,FloatBuffer.wrap(new float[]{0f}),new long[]{1});
       OnnxTensor ct=OnnxTensor.createTensor(env,cond,new long[]{1,T,1536},OnnxJavaType.FLOAT16);
       OnnxTensor gt=OnnxTensor.createTensor(env,FloatBuffer.wrap(new float[]{5f}),new long[]{1})){
     append(String.format(Locale.ROOT,"DiT session ready: %.3f s",(System.nanoTime()-start)/1e9));
     Map<String,OnnxTensor> feed=new HashMap<>();feed.put("x",xt);feed.put("t",tt);feed.put("cond",ct);feed.put("guidance",gt);
     long t=System.nanoTime();
     try(OrtSession.Result result=session.run(feed)){
      OnnxTensor velocity=(OnnxTensor)result.get("v").orElseThrow(()->new IOException("Missing v"));
      if(velocity.getInfo().type!=OnnxJavaType.FLOAT||!Arrays.equals(velocity.getInfo().getShape(),new long[]{1,L,64}))throw new IOException("Invalid velocity shape or type");
      FloatBuffer values=velocity.getFloatBuffer();
      if(values==null||values.remaining()!=L*64)throw new IOException("Invalid velocity buffer");
      double energy=0;int n=0;
      while(values.hasRemaining()){float v=values.get();if(!Float.isFinite(v)||!Float.isFinite(x[n++]+(199f/999f)*v))throw new IOException("Non-finite velocity or Euler update");energy+=(double)v*v;}
      if(!(energy>0))throw new IOException("Zero velocity");
      append(String.format(Locale.ROOT,"DiT one-step inference: %.3f s; %d finite velocities",(System.nanoTime()-t)/1e9,n));
     }
   }
  }
  append("DIT TURBO SMALL CPU INFERENCE PASS (synthetic conditioning; no mesh)");
 }

 private void dinoSmoke()throws Exception{
  File f=new File(models(),MODELS[0][0]);
  if(!f.isFile()){append("NOT IMPORTED: "+MODELS[0][0]);return;}
  if(!hash(f).equals(MODELS[0][1]))throw new IOException("DINO integrity failed");
  final int side=1022,plane=side*side;
  FloatBuffer image=ByteBuffer.allocateDirect(3*plane*4).order(ByteOrder.nativeOrder()).asFloatBuffer();
  for(int c=0;c<3;c++)for(int y=0;y<side;y++)for(int x=0;x<side;x++)image.put((x-511)*(x-511)+(y-511)*(y-511)<160000?0.25f:1f);
  image.flip();
  OrtEnvironment env=OrtEnvironment.getEnvironment();
  append("DINOv2 INT8: 1022x1022 synthetic test image, CPU only");
  try(OrtSession.SessionOptions o=new OrtSession.SessionOptions()){
   o.setIntraOpNumThreads(Math.min(4,Runtime.getRuntime().availableProcessors()));o.setInterOpNumThreads(1);o.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT);
   long start=System.nanoTime();
   try(OrtSession session=env.createSession(f.getAbsolutePath(),o);OnnxTensor input=OnnxTensor.createTensor(env,image,new long[]{1,3,side,side})){
    append(String.format(Locale.ROOT,"DINO session ready: %.3f s",(System.nanoTime()-start)/1e9));
    long t=System.nanoTime();
    try(OrtSession.Result result=session.run(Collections.singletonMap("image",input))){
     double seconds=(System.nanoTime()-t)/1e9;
     OnnxTensor cond=(OnnxTensor)result.get("cond").orElseThrow(()->new IOException("Missing cond"));
     if(cond.getInfo().type!=OnnxJavaType.FLOAT16||!Arrays.equals(cond.getInfo().getShape(),new long[]{1,5330,1536}))throw new IOException("Invalid cond tensor");
     ShortBuffer b=cond.getShortBuffer();int n=5330*1536;
     if(b==null||b.remaining()!=n)throw new IOException("Invalid condition buffer");
     boolean varied=false;short first=b.get(b.position());
     while(b.hasRemaining()){short value=b.get();if((value&0x7c00)==0x7c00)throw new IOException("Non-finite FP16 feature");varied|=value!=first;}
     if(!varied)throw new IOException("Constant features");
     append(String.format(Locale.ROOT,"DINO inference: %.3f s; %d finite FP16 features",seconds,n));
    }
   }
  }
  append("DINO CPU INFERENCE PASS (synthetic image; no mesh)");
 }

}
