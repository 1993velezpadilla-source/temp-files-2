import os, io, uuid, base64, secrets, zipfile, re
import requests
from flask import Flask, request, jsonify, Response, abort
from PIL import Image
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
Image.MAX_IMAGE_PIXELS = 16000000
REPO = "1993velezpadilla-source/temp-files-2"
BRANCH = "feature/hunyuan-remote-bridge-v1"
WORKFLOW = "hunyuan-remote-bridge.yml"
BASE = "https://api.github.com/repos/" + REPO

@app.before_request
def auth():
    key = os.environ.get("BRIDGE_KEY", "")
    if not key or not secrets.compare_digest(request.headers.get("Authorization",""), "Bearer " + key):
        abort(401)

def gh(method, path, **kwargs):
    r = requests.request(method, BASE + path, headers={"Authorization":"Bearer "+os.environ["GITHUB_TOKEN"],"Accept":"application/vnd.github+json"}, timeout=60, **kwargs)
    if not r.ok:
        app.logger.warning("GitHub status %s", r.status_code)
        abort(502)
    return r

def valid(job):
    if not re.fullmatch("[a-f0-9]{32}", job): abort(404)

@app.post("/jobs")
def create():
    try:
        image = Image.open(io.BytesIO(request.get_data()))
        if image.width * image.height > 16000000: abort(413)
        image = image.convert("RGBA")
        image.thumbnail((2048,2048))
        buf = io.BytesIO()
        image.save(buf, format="PNG")
    except (OSError, ValueError, Image.DecompressionBombError):
        abort(400)
    if buf.tell() > 10*1024*1024: abort(413)
    job = uuid.uuid4().hex
    path = f"bridge-inputs/{job}.png"
    gh("PUT","/contents/"+path,json={"message":"Bridge input "+job,"content":base64.b64encode(buf.getvalue()).decode(),"branch":BRANCH})
    gh("POST",f"/actions/workflows/{WORKFLOW}/dispatches",json={"ref":BRANCH,"inputs":{"job_id":job,"image_path":path}})
    return jsonify(job_id=job,status="queued"),202

def run_for(job):
    valid(job)
    for page in range(1,11):
        runs=gh("GET",f"/actions/workflows/{WORKFLOW}/runs",params={"branch":BRANCH,"per_page":100,"page":page}).json()["workflow_runs"]
        for run in runs:
            if run.get("display_title") == "Bridge "+job: return run
        if len(runs)<100: break
    return None

@app.get("/jobs/<job>")
def status(job):
    run=run_for(job)
    return jsonify(job_id=job,status=run["status"] if run else "pending_dispatch",conclusion=run.get("conclusion") if run else None)

@app.get("/jobs/<job>/model")
def model(job):
    run=run_for(job)
    if not run or run.get("conclusion")!="success": abort(409)
    artifacts=gh("GET",f"/actions/runs/{run['id']}/artifacts").json()["artifacts"]
    artifact=next((a for a in artifacts if a["name"]=="bridge-"+job and not a["expired"]),None)
    if not artifact: abort(404)
    if artifact["size_in_bytes"]>100*1024*1024: abort(413)
    data=gh("GET",f"/actions/artifacts/{artifact['id']}/zip").content
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info=z.getinfo("hunyuan-mini-cpu-192.glb")
        if info.file_size>100*1024*1024: abort(413)
        glb=z.read(info)
    if glb[:4]!=b"glTF": abort(502)
    return Response(glb,mimetype="model/gltf-binary",headers={"Content-Disposition":f'attachment; filename="{job}.glb"'})
