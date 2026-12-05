"""Real VAE-query CPU smoke test; no synthetic model and no full mesh claim."""
import hashlib
import pathlib
import urllib.request
import os
import time
import json
import numpy as np
import onnxruntime as ort

URL="https://huggingface.co/creador/hunyuan3d-2mini-turbo-onnx/resolve/main/vae_query.onnx"
SHA="22c85052811c07ebac315b55a2c94a767723105767ed257832167d1a5838f310"
path=pathlib.Path("vae_query.onnx")
if not path.exists():
    with urllib.request.urlopen(URL, timeout=120) as r, path.open("wb") as out:
        while chunk := r.read(1024*1024):
            out.write(chunk)
assert hashlib.sha256(path.read_bytes()).hexdigest()==SHA, "Model hash mismatch"
options=ort.SessionOptions()
options.intra_op_num_threads=4
options.inter_op_num_threads=1
options.graph_optimization_level=ort.GraphOptimizationLevel.ORT_DISABLE_ALL
start=time.perf_counter()
session=ort.InferenceSession(str(path), sess_options=options, providers=["CPUExecutionProvider"])
print("Inputs:", [(i.name,i.shape,i.type) for i in session.get_inputs()], flush=True)
print("Outputs:", [(i.name,i.shape,i.type) for i in session.get_outputs()], flush=True)
assert session.get_providers()==["CPUExecutionProvider"]
points=np.linspace(-1.01,1.01,96,dtype=np.float32).reshape(1,32,3)
k=np.zeros((1,8,3072,64),dtype=np.float16)
v=np.zeros_like(k)
feed={"points":points,"k":k,"v":v}
t=time.perf_counter()
logits=session.run(["logits"],feed)[0]
elapsed=time.perf_counter()-t
assert logits.size==32 and np.isfinite(logits).all(), "Invalid output"
repeat=session.run(["logits"],feed)[0]
np.testing.assert_allclose(logits,repeat,rtol=1e-5,atol=1e-5)
print(json.dumps({"runtime":ort.__version__,"provider":session.get_providers(),"points":32,"latents":3072,"seconds":elapsed,"total_seconds":time.perf_counter()-start,"finite":True,"repeatable":True,"qualification":"synthetic inputs, real occupancy model only"}),flush=True)
