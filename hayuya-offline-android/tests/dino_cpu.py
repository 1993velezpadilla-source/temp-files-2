"""Qualify the real DINO graph on the newer CPU runtime, not just session loading."""
import sys, time, json
from pathlib import Path
import numpy as np
from full_cpu_pipeline import get_model, MODELS
import onnxruntime as ort
p=get_model("dinov2_giant_1022_int8.onnx",Path("models"),True)
o=ort.SessionOptions()
o.intra_op_num_threads=4
o.inter_op_num_threads=1
o.graph_optimization_level=ort.GraphOptimizationLevel.ORT_ENABLE_ALL
t=time.perf_counter()
s=ort.InferenceSession(str(p),sess_options=o,providers=["CPUExecutionProvider"])
print("SESSION",ort.__version__,time.perf_counter()-t,flush=True)
assert s.get_providers()==["CPUExecutionProvider"]
image=np.ones((1,3,1022,1022),np.float32)
yy,xx=np.ogrid[:1022,:1022]
mask=(xx-511)**2+(yy-511)**2<400**2
image[0,:,mask]=0.25
t=time.perf_counter()
cond=s.run(["cond"],{"image":image})[0]
assert cond.shape==(1,5330,1536) and cond.dtype==np.float16
assert np.isfinite(cond).all() and np.std(cond.astype(np.float32))>0
print(json.dumps({"runtime":ort.__version__,"provider":s.get_providers(),"seconds":time.perf_counter()-t,"shape":list(cond.shape),"dtype":str(cond.dtype),"finite":True,"qualification":"DINO real inference, synthetic image"}),flush=True)
