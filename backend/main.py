from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
import uvicorn

from scanner import run_full_scan
from database import create_scan_session, get_scan_session
from payments import create_checkout_session
from pdf_generator import generate_report_pdf

app = FastAPI(title="Security Scanner API")

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # For production, read from env
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

class CheckoutRequest(BaseModel):
    session_id: str

@app.post("/api/scan")
def scan_url(request: ScanRequest):
    if not request.url:
        raise HTTPException(status_code=400, detail="URL is required")
        
    try:
        # 1. Run the scan
        scan_results = run_full_scan(request.url)
        
        # 2. Store session in DB
        session_id = create_scan_session(request.url, scan_results)
        
        # 3. Return results and session_id
        return {
            "session_id": session_id,
            "results": scan_results
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/create-checkout-session")
def create_checkout(request: CheckoutRequest):
    # Verify session exists
    session = get_scan_session(request.session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Scan session not found")
        
    result = create_checkout_session(request.session_id)
    if "error" in result:
        raise HTTPException(status_code=500, detail=result["error"])
        
    return {"url": result["url"]}

@app.get("/api/download-report/{session_id}")
def download_report(session_id: str):
    session = get_scan_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Scan session not found")
        
    pdf_buffer = generate_report_pdf(session)
    
    return StreamingResponse(
        pdf_buffer, 
        media_type="application/pdf", 
        headers={"Content-Disposition": f"attachment; filename=security_report_{session_id}.pdf"}
    )

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
