"""Real Hunyuan Mini Turbo CPU chain; no placeholder geometry.
Based on the public ONNX model card. Powered by Tencent Hunyuan.
Inputs are a generated test illustration or a user-supplied image already
isolated on white. This is shape generation only, not texture generation.
"""
import argparse
import gc
import hashlib
import json
from pathlib import Path
import time
import urllib.request
import numpy as np
import onnxruntime as ort
from PIL import Image, ImageDraw, ImageOps
from skimage.measure import marching_cubes
import trimesh

BASE="https://huggingface.co/creador/hunyuan3d-2mini-turbo-onnx/resolve/main/"
MODELS={
 "dinov2_giant_1022_int8.onnx":"8429fb4bde0bccf4ed87429cd457f18993bcbc88a090512ea93192c8931c0de2",
 "dit_turbo.onnx":"c86df6cba75bb91874d521004a650d3d5ac7ce6b2406955e62ca6d54a9b6be7a",
 "vae_kv.onnx":"e508ca1b332394f0c996fd0157f4f0b4a4f76178e8fcbaa13e3e4a51b9de217e",
 "vae_query.onnx":"22c85052811c07ebac315b55a2c94a767723105767ed257832167d1a5838f310",
}
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        while chunk:=f.read(1024*1024): h.update(chunk)
    return h.hexdigest()

def get_model(name, folder, allow_download):
    folder.mkdir(parents=True,exist_ok=True)
    p=folder/name
    if p.exists() and digest(p)==MODELS[name]: return p
    if not allow_download: raise RuntimeError(f"Missing or invalid offline model: {name}")
    temp=p.with_suffix(".part")
    try:
        print("Downloading",name,flush=True)
        with urllib.request.urlopen(BASE+name,timeout=180) as r,temp.open("wb") as f:
            while chunk:=r.read(1024*1024): f.write(chunk)
        if digest(temp)!=MODELS[name]: raise RuntimeError(f"Hash mismatch: {name}")
        temp.replace(p)
    finally:
        if temp.exists(): temp.unlink()
    return p

def session(name,args):
    p=get_model(name,args.models,args.download)
    o=ort.SessionOptions()
    o.intra_op_num_threads=args.threads
    o.inter_op_num_threads=1
    o.graph_optimization_level=ort.GraphOptimizationLevel.ORT_DISABLE_ALL
    s=ort.InferenceSession(str(p),sess_options=o,providers=["CPUExecutionProvider"])
    assert s.get_providers()==["CPUExecutionProvider"]
    print(name,[(x.name,x.shape,x.type) for x in s.get_inputs()],flush=True)
    return s

def check(a,shape):
    assert a.shape==shape,(a.shape,shape)
    assert np.isfinite(a).all(),"Nonfinite tensor"

def image_tensor(args):
    if args.image:
        im=Image.open(args.image).convert("RGBA")
        bg=Image.new("RGBA",im.size,"white"); bg.alpha_composite(im)
        im=ImageOps.contain(bg.convert("RGB"),(870,870))
        canvas=Image.new("RGB",(1022,1022),"white")
        canvas.paste(im,((1022-im.width)//2,(1022-im.height)//2))
    else:
        canvas=Image.new("RGB",(1022,1022),"white")
        d=ImageDraw.Draw(canvas)
        d.ellipse((190,150,832,820),fill="#3678af",outline="#163e61",width=12)
        d.ellipse((260,225,550,510),fill="#70b1e0")
        d.ellipse((540,400,660,520),fill="#142d44")
        d.ellipse((340,400,460,520),fill="#142d44")
        d.arc((380,480,620,690),10,170,fill="#142d44",width=18)
        d.ellipse((220,740,425,865),fill="#3678af")
        d.ellipse((595,740,800,865),fill="#3678af")
    canvas.save(args.out/"input.png")
    return np.ascontiguousarray(np.asarray(canvas,dtype=np.float32).transpose(2,0,1)[None]/255)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--models",type=Path,default=Path("models"))
    p.add_argument("--out",type=Path,default=Path("out"))
    p.add_argument("--image",type=Path)
    p.add_argument("--download",action="store_true")
    p.add_argument("--mode",choices=["full","vae"],default="full")
    p.add_argument("--threads",type=int,default=4)
    p.add_argument("--resolution",type=int,default=64)
    p.add_argument("--chunk",type=int,default=1024)
    args=p.parse_args()
    assert 16<=args.resolution<=128 and 1<=args.chunk<=4096 and args.threads>=1
    args.out.mkdir(parents=True,exist_ok=True)
    report={"mode":args.mode,"seed":12345,"provider":"CPUExecutionProvider","resolution":args.resolution,"timings_seconds":{}}
    def mark(name,t):
        report["timings_seconds"][name]=time.perf_counter()-t
        print(name,report["timings_seconds"][name],flush=True)
    x=np.random.default_rng(12345).standard_normal((1,3072,64),dtype=np.float32)
    if args.mode=="full":
        image=image_tensor(args); t=time.perf_counter()
        s=session("dinov2_giant_1022_int8.onnx",args)
        cond=s.run(["cond"],{"image":image})[0]
        check(cond,(1,5330,1536));assert cond.dtype==np.float16
        mark("dino",t);del s,image;gc.collect()
        t=time.perf_counter();s=session("dit_turbo.onnx",args)
        sigmas=np.array([0,199/999,399/999,599/999,799/999,1],dtype=np.float32)
        for i in range(5):
            st=time.perf_counter()
            v=s.run(["v"],{"x":x,"t":sigmas[i:i+1],"cond":cond,"guidance":np.array([5],dtype=np.float32)})[0]
            check(v,x.shape)
            x=np.ascontiguousarray(x+(sigmas[i+1]-sigmas[i])*v)
            check(x,(1,3072,64));mark("dit_step_"+str(i+1),st)
        mark("dit_total",t);del s,cond,v;gc.collect()
    t=time.perf_counter();s=session("vae_kv.onnx",args)
    k,v=s.run(["k","v"],{"latents":x})
    for a in (k,v):
        check(a,(1,8,3072,64));assert a.dtype==np.float16
    mark("vae_kv",t);del s,x;gc.collect()
    t=time.perf_counter();s=session("vae_query.onnx",args)
    if args.mode=="vae":
        pts=np.linspace(-1.01,1.01,96,dtype=np.float32).reshape(1,32,3)
        a=s.run(["logits"],{"points":pts,"k":k,"v":v})[0]
        b=s.run(["logits"],{"points":pts,"k":k,"v":v})[0]
        check(a,(32,));np.testing.assert_allclose(a,b,rtol=1e-5,atol=1e-5)
        mark("vae_query",t)
        report.update({"finite":True,"repeatable":True,"qualification":"real VAE KV + query, synthetic latents; no mesh claim"})
    else:
        n=args.resolution;axis=np.linspace(-1.01,1.01,n,dtype=np.float32)
        field=np.empty(n**3,dtype=np.float32)
        for start in range(0,field.size,args.chunk):
            idx=np.arange(start,min(start+args.chunk,field.size))
            pts=np.stack((axis[idx//(n*n)],axis[(idx//n)%n],axis[idx%n]),axis=-1)[None]
            values=s.run(["logits"],{"points":pts,"k":k,"v":v})[0]
            check(values,(len(idx),));field[start:start+len(idx)]=values
            if start%(args.chunk*32)==0: print("query",start,field.size,flush=True)
        mark("vae_query",t);del s,k,v;gc.collect()
        report.update({"logit_min":float(field.min()),"logit_max":float(field.max())})
        if not field.min()<0<field.max(): raise RuntimeError("No zero crossing; cannot claim generated geometry")
        t=time.perf_counter()
        verts,faces,_,_=marching_cubes(field.reshape(n,n,n),level=0,spacing=(float(axis[1]-axis[0]),)*3,gradient_direction="descent",allow_degenerate=False)
        verts+=float(axis[0])
        mesh=trimesh.Trimesh(vertices=verts,faces=faces,process=True)
        if mesh.volume<0: mesh.invert()
        assert len(mesh.vertices)>0 and len(mesh.faces)>0 and np.isfinite(mesh.vertices).all()
        path=args.out/"generated.glb";mesh.export(path)
        loaded=trimesh.load(path,force="scene")
        assert sum(len(m.faces) for m in loaded.geometry.values())==len(mesh.faces)
        mark("mesh_export",t)
        report.update({"vertices":len(mesh.vertices),"faces":len(mesh.faces),"watertight":bool(mesh.is_watertight),"glb_bytes":path.stat().st_size,"glb_sha256":digest(path),"qualification":"real full CPU chain on test image; geometry only"})
    (args.out/"report.json").write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)

if __name__=="__main__": main()
