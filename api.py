from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from detector import detect

app = FastAPI(
    title="Prompt Injection Detector API",
    description="Detects jailbreaks, roleplay bypasses, indirect injections and encoding tricks.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class PromptRequest(BaseModel):
    text: str

@app.get("/")
def root():
    return {"status": "running", "tool": "Prompt Injection Detector"}

@app.post("/detect")
def detect_prompt(req: PromptRequest):
    result = detect(req.text)
    return JSONResponse(content=result)

@app.get("/health")
def health():
    return {"status": "ok"}