# main.py
from fastapi import FastAPI, HTTPException, Depends, File, UploadFile, Form, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, Enum as SQLEnum, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from pydantic import BaseModel, EmailStr, validator
from datetime import datetime, timedelta
from typing import Optional, List
import enum
import uuid
import random
import hashlib
import os
from passlib.context import CryptContext
import jwt

# Configuration
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://user:password@localhost/qr_coupon_db")
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"

# Database Setup
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# FastAPI App
app = FastAPI(title="QR Coupon Program API", version="1.0.0")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Enums
class ParticipantType(str, enum.Enum):
    CONSUMER = "consumer"
    CONTRACTOR = "contractor"

class CouponStatus(str, enum.Enum):
    PENDING = "pending_validation"
    VALIDATED = "validated"
    REJECTED = "rejected"
    REDEEMED = "redeemed"

class Currency(str, enum.Enum):
    AED = "AED"
    OMR = "OMR"
    BHD = "BHD"
    QAR = "QAR"

# Database Models
class Dealer(Base):
    __tablename__ = "dealers"
    id = Column(Integer, primary_key=True, index=True)
    dealer_code = Column(String, unique=True, index=True)
    name = Column(String)
    unit = Column(String)
    region = Column(String)
    country = Column(String)
    currency = Column(SQLEnum(Currency))
    is_active = Column(Boolean, default=True)

class Submission(Base):
    __tablename__ = "submissions"
    id = Column(Integer, primary_key=True, index=True)
    serial_number = Column(String, unique=True, index=True)
    dealer_id = Column(Integer)
    participant_type = Column(SQLEnum(ParticipantType))
    name = Column(String)
    mobile = Column(String, index=True)
    whatsapp_opted = Column(Boolean, default=True)
    invoice_path = Column(String)
    invoice_hash = Column(String, index=True)
    coupon_denomination = Column(Integer)
    coupon_retailer = Column(String)
    voucher_code = Column(String, nullable=True)
    voucher_expiry = Column(DateTime, nullable=True)
    status = Column(SQLEnum(CouponStatus), default=CouponStatus.PENDING)
    national_id_path = Column(String, nullable=True)
    national_id_number_encrypted = Column(String, nullable=True)
    national_id_last4 = Column(String, nullable=True)
    location_lat = Column(Float, nullable=True)
    location_lon = Column(Float, nullable=True)
    device_info = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    validated_at = Column(DateTime, nullable=True)
    message1_sent = Column(Boolean, default=False)
    message2_sent = Column(Boolean, default=False)

class CouponPool(Base):
    __tablename__ = "coupon_pool"
    id = Column(Integer, primary_key=True, index=True)
    retailer = Column(String)
    denomination = Column(Integer)
    voucher_code = Column(String, unique=True)
    expiry_date = Column(DateTime)
    is_allocated = Column(Boolean, default=False)
    allocated_to_serial = Column(String, nullable=True)
    country = Column(String)
    currency = Column(SQLEnum(Currency))

class ProbabilityRule(Base):
    __tablename__ = "probability_rules"
    id = Column(Integer, primary_key=True, index=True)
    unit = Column(String)
    region = Column(String, nullable=True)
    denomination = Column(Integer)
    probability = Column(Float)  # 0-100
    currency = Column(SQLEnum(Currency))

class LuckyDrawEntry(Base):
    __tablename__ = "lucky_draw_entries"
    id = Column(Integer, primary_key=True, index=True)
    serial_number = Column(String, index=True)
    submission_id = Column(Integer)
    campaign_name = Column(String)
    is_winner = Column(Boolean, default=False)
    drawn_at = Column(DateTime, nullable=True)

class AdminUser(Base):
    __tablename__ = "admin_users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="admin")

# Pydantic Models
class ScanRequest(BaseModel):
    dealer_code: str
    participant_type: ParticipantType
    name: str
    mobile: str
    whatsapp_opted: bool = True
    location_lat: Optional[float] = None
    location_lon: Optional[float] = None
    device_info: Optional[dict] = None

    @validator('mobile')
    def validate_mobile(cls, v):
        if not v.startswith('+'):
            raise ValueError('Mobile must include country code with +')
        return v

class ScratchCardResponse(BaseModel):
    serial_number: str
    denomination: int
    retailer: str
    currency: str
    status: str
    message: str
    requires_kyc: bool

class KYCUploadResponse(BaseModel):
    success: bool
    message: str
    serial_number: str

class VoucherResponse(BaseModel):
    serial_number: str
    retailer: str
    denomination: int
    voucher_code: str
    expiry_date: datetime
    currency: str
    status: str

class AdminLoginRequest(BaseModel):
    username: str
    password: str

class SubmissionStats(BaseModel):
    total_scans: int
    pending_validation: int
    validated: int
    rejected: int
    total_coupons_value: float
    by_retailer: dict
    by_denomination: dict

# Dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_admin(credentials: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid authentication")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication")
    
    user = db.query(AdminUser).filter(AdminUser.username == username).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user

# Helper Functions
def generate_serial_number(dealer_code: str, country: str):
    prefix = country[:2].upper()
    unique_id = str(uuid.uuid4().int)[:8]
    return f"{prefix}-{unique_id}"

def hash_invoice(file_content: bytes) -> str:
    return hashlib.sha256(file_content).hexdigest()

def allocate_coupon(dealer_id: int, db: Session) -> tuple:
    dealer = db.query(Dealer).filter(Dealer.id == dealer_id).first()
    if not dealer:
        raise HTTPException(status_code=404, detail="Dealer not found")
    
    # Get probability rules for this unit
    rules = db.query(ProbabilityRule).filter(
        ProbabilityRule.unit == dealer.unit,
        ProbabilityRule.currency == dealer.currency
    ).all()
    
    if not rules:
        raise HTTPException(status_code=500, detail="No probability rules configured")
    
    # Weighted random selection
    denominations = [rule.denomination for rule in rules]
    weights = [rule.probability for rule in rules]
    selected_denomination = random.choices(denominations, weights=weights)[0]
    
    # Get available coupon from pool
    available_coupon = db.query(CouponPool).filter(
        CouponPool.denomination == selected_denomination,
        CouponPool.is_allocated == False,
        CouponPool.currency == dealer.currency
    ).first()
    
    if not available_coupon:
        raise HTTPException(status_code=500, detail=f"No {selected_denomination} coupons available")
    
    return selected_denomination, available_coupon.retailer

async def send_whatsapp_message(mobile: str, message: str):
    # Integration with WhatsApp Business API
    # This is a placeholder - implement actual WhatsApp Business API call
    print(f"Sending WhatsApp to {mobile}: {message}")
    # await whatsapp_client.send_message(mobile, message)

async def send_sms_message(mobile: str, message: str):
    # SMS fallback
    print(f"Sending SMS to {mobile}: {message}")
    # await sms_client.send_message(mobile, message)

def process_ocr_invoice(file_path: str) -> dict:
    # Placeholder for OCR processing
    # Implement with Tesseract, Google Vision, AWS Textract, etc.
    return {
        "products_found": ["Royale Smart Clean", "Ultima Protek"],
        "total_amount": 150.00,
        "eligible": True
    }

def process_ocr_national_id(file_path: str) -> dict:
    # Placeholder for National ID OCR
    return {
        "id_number": "784-1234-5678901-1",
        "name": "John Doe",
        "confidence": 0.95
    }

def encrypt_id_number(id_number: str) -> str:
    # Simple encryption - use proper encryption in production
    return hashlib.sha256(id_number.encode()).hexdigest()

# API Endpoints

@app.post("/api/v1/scan", response_model=ScratchCardResponse)
async def create_submission(
    scan_data: ScanRequest,
    invoice: UploadFile = File(...),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    db: Session = Depends(get_db)
):
    """
    Step 1-6: Create submission and reveal scratch card
    """
    # Verify dealer
    dealer = db.query(Dealer).filter(Dealer.dealer_code == scan_data.dealer_code).first()
    if not dealer or not dealer.is_active:
        raise HTTPException(status_code=404, detail="Invalid dealer code")
    
    # Check file size
    content = await invoice.read()
    if len(content) > 10 * 1024 * 1024:  # 10MB
        raise HTTPException(status_code=413, detail="File too large (max 10MB)")
    
    # Check duplicate invoice
    invoice_hash_value = hash_invoice(content)
    existing = db.query(Submission).filter(Submission.invoice_hash == invoice_hash_value).first()
    if existing:
        raise HTTPException(status_code=409, detail="Invoice already submitted")
    
    # Save invoice
    invoice_filename = f"{uuid.uuid4()}_{invoice.filename}"
    invoice_path = f"uploads/invoices/{invoice_filename}"
    os.makedirs("uploads/invoices", exist_ok=True)
    with open(invoice_path, "wb") as f:
        f.write(content)
    
    # Allocate coupon
    denomination, retailer = allocate_coupon(dealer.id, db)
    
    # Generate serial number
    serial_number = generate_serial_number(dealer.dealer_code, dealer.country)
    
    # Create submission
    submission = Submission(
        serial_number=serial_number,
        dealer_id=dealer.id,
        participant_type=scan_data.participant_type,
        name=scan_data.name,
        mobile=scan_data.mobile,
        whatsapp_opted=scan_data.whatsapp_opted,
        invoice_path=invoice_path,
        invoice_hash=invoice_hash_value,
        coupon_denomination=denomination,
        coupon_retailer=retailer,
        location_lat=scan_data.location_lat,
        location_lon=scan_data.location_lon,
        device_info=scan_data.device_info,
        status=CouponStatus.PENDING
    )
    
    db.add(submission)
    db.commit()
    db.refresh(submission)
    
    # For consumers, send message 1 immediately
    # For contractors, wait for KYC
    requires_kyc = scan_data.participant_type == ParticipantType.CONTRACTOR
    
    if not requires_kyc and scan_data.whatsapp_opted:
        message = f"""🎉 Congratulations! You have won a {retailer} voucher worth {dealer.currency.value} {denomination}.

Coupon Serial No.: {serial_number}

Status: Pending Validation (up to 24-48 hours)

✅ This coupon number also qualifies you for the Beautiful Homes Lucky Draw."""
        
        background_tasks.add_task(send_whatsapp_message, scan_data.mobile, message)
        submission.message1_sent = True
        db.commit()
    
    return ScratchCardResponse(
        serial_number=serial_number,
        denomination=denomination,
        retailer=retailer,
        currency=dealer.currency.value,
        status="pending_validation",
        message="Your submission is pending validation (up to 24-48 hours)",
        requires_kyc=requires_kyc
    )

@app.post("/api/v1/kyc/{serial_number}", response_model=KYCUploadResponse)
async def upload_kyc(
    serial_number: str,
    national_id: UploadFile = File(...),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    db: Session = Depends(get_db)
):
    """
    Step 7: Upload National ID for contractors
    """
    submission = db.query(Submission).filter(Submission.serial_number == serial_number).first()
    if not submission:
        raise HTTPException(status_code=404, detail="Submission not found")
    
    if submission.participant_type != ParticipantType.CONTRACTOR:
        raise HTTPException(status_code=400, detail="KYC not required for consumers")
    
    if submission.national_id_path:
        raise HTTPException(status_code=409, detail="KYC already submitted")
    
    # Save ID image
    id_content = await national_id.read()
    id_filename = f"{uuid.uuid4()}_{national_id.filename}"
    id_path = f"uploads/kyc/{id_filename}"
    os.makedirs("uploads/kyc", exist_ok=True)
    with open(id_path, "wb") as f:
        f.write(id_content)
    
    # Process OCR
    ocr_result = process_ocr_national_id(id_path)
    
    if ocr_result["confidence"] < 0.8:
        # Flag for manual review
        pass
    
    id_number = ocr_result["id_number"]
    encrypted_id = encrypt_id_number(id_number)
    last4 = id_number[-4:] if len(id_number) >= 4 else id_number
    
    # Update submission
    submission.national_id_path = id_path
    submission.national_id_number_encrypted = encrypted_id
    submission.national_id_last4 = last4
    db.commit()
    
    # Now send Message 1 for contractor
    if submission.whatsapp_opted:
        dealer = db.query(Dealer).filter(Dealer.id == submission.dealer_id).first()
        message = f"""🎉 Congratulations! You have won a {submission.coupon_retailer} voucher worth {dealer.currency.value} {submission.coupon_denomination}.

Coupon Serial No.: {serial_number}

Status: Pending Validation (up to 24-48 hours)

✅ This coupon number also qualifies you for the Beautiful Homes Lucky Draw."""
        
        background_tasks.add_task(send_whatsapp_message, submission.mobile, message)
        submission.message1_sent = True
        db.commit()
    
    return KYCUploadResponse(
        success=True,
        message="National ID uploaded successfully. You will receive confirmation shortly.",
        serial_number=serial_number
    )

@app.get("/api/v1/voucher/{serial_number}", response_model=VoucherResponse)
def get_voucher(serial_number: str, db: Session = Depends(get_db)):
    """
    Get voucher details by serial number
    """
    submission = db.query(Submission).filter(Submission.serial_number == serial_number).first()
    if not submission:
        raise HTTPException(status_code=404, detail="Voucher not found")
    
    if submission.status != CouponStatus.VALIDATED:
        raise HTTPException(status_code=400, detail="Voucher not yet validated")
    
    dealer = db.query(Dealer).filter(Dealer.id == submission.dealer_id).first()
    
    return VoucherResponse(
        serial_number=submission.serial_number,
        retailer=submission.coupon_retailer,
        denomination=submission.coupon_denomination,
        voucher_code=submission.voucher_code,
        expiry_date=submission.voucher_expiry,
        currency=dealer.currency.value,
        status=submission.status.value
    )

# Admin Endpoints

@app.post("/api/v1/admin/login")
def admin_login(login_data: AdminLoginRequest, db: Session = Depends(get_db)):
    """
    Admin login
    """
    user = db.query(AdminUser).filter(AdminUser.username == login_data.username).first()
    if not user or not pwd_context.verify(login_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token_data = {"sub": user.username}
    token = jwt.encode(token_data, SECRET_KEY, algorithm=ALGORITHM)
    
    return {"access_token": token, "token_type": "bearer"}

@app.get("/api/v1/admin/submissions", dependencies=[Depends(get_current_admin)])
def get_submissions(
    status: Optional[CouponStatus] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """
    Get all submissions with filtering
    """
    query = db.query(Submission)
    if status:
        query = query.filter(Submission.status == status)
    
    submissions = query.offset(skip).limit(limit).all()
    return submissions

@app.post("/api/v1/admin/validate/{serial_number}", dependencies=[Depends(get_current_admin)])
async def validate_submission(
    serial_number: str,
    approved: bool = Form(...),
    rejection_reason: Optional[str] = Form(None),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    db: Session = Depends(get_db)
):
    """
    Validate or reject a submission
    """
    submission = db.query(Submission).filter(Submission.serial_number == serial_number).first()
    if not submission:
        raise HTTPException(status_code=404, detail="Submission not found")
    
    if approved:
        # Allocate voucher code from pool
        coupon = db.query(CouponPool).filter(
            CouponPool.denomination == submission.coupon_denomination,
            CouponPool.retailer == submission.coupon_retailer,
            CouponPool.is_allocated == False
        ).first()
        
        if not coupon:
            raise HTTPException(status_code=500, detail="No voucher codes available")
        
        # Update coupon pool
        coupon.is_allocated = True
        coupon.allocated_to_serial = serial_number
        
        # Update submission
        submission.status = CouponStatus.VALIDATED
        submission.voucher_code = coupon.voucher_code
        submission.voucher_expiry = coupon.expiry_date
        submission.validated_at = datetime.utcnow()
        
        # Add to lucky draw
        lucky_draw = LuckyDrawEntry(
            serial_number=serial_number,
            submission_id=submission.id,
            campaign_name="Beautiful Homes Lucky Draw"
        )
        db.add(lucky_draw)
        
        # Send Message 2
        if submission.whatsapp_opted:
            dealer = db.query(Dealer).filter(Dealer.id == submission.dealer_id).first()
            message = f"""✅ Your invoice has been validated.

Voucher: {submission.coupon_retailer} {dealer.currency.value} {submission.coupon_denomination}

Voucher Code: {coupon.voucher_code}

Valid till: {coupon.expiry_date.strftime('%d %b %Y')}

Terms & conditions apply. Enjoy shopping! 🛍️"""
            
            background_tasks.add_task(send_whatsapp_message, submission.mobile, message)
            submission.message2_sent = True
    else:
        submission.status = CouponStatus.REJECTED
    
    db.commit()
    
    return {"success": True, "status": submission.status.value}

@app.get("/api/v1/admin/stats", response_model=SubmissionStats, dependencies=[Depends(get_current_admin)])
def get_statistics(db: Session = Depends(get_db)):
    """
    Get dashboard statistics
    """
    total = db.query(Submission).count()
    pending = db.query(Submission).filter(Submission.status == CouponStatus.PENDING).count()
    validated = db.query(Submission).filter(Submission.status == CouponStatus.VALIDATED).count()
    rejected = db.query(Submission).filter(Submission.status == CouponStatus.REJECTED).count()
    
    # Calculate total value
    validated_submissions = db.query(Submission).filter(Submission.status == CouponStatus.VALIDATED).all()
    total_value = sum(s.coupon_denomination for s in validated_submissions)
    
    # By retailer
    by_retailer = {}
    for s in validated_submissions:
        by_retailer[s.coupon_retailer] = by_retailer.get(s.coupon_retailer, 0) + 1
    
    # By denomination
    by_denomination = {}
    for s in validated_submissions:
        by_denomination[s.coupon_denomination] = by_denomination.get(s.coupon_denomination, 0) + 1
    
    return SubmissionStats(
        total_scans=total,
        pending_validation=pending,
        validated=validated,
        rejected=rejected,
        total_coupons_value=total_value,
        by_retailer=by_retailer,
        by_denomination=by_denomination
    )

@app.post("/api/v1/admin/coupon-pool", dependencies=[Depends(get_current_admin)])
def add_coupon_to_pool(
    retailer: str = Form(...),
    denomination: int = Form(...),
    voucher_code: str = Form(...),
    expiry_date: datetime = Form(...),
    country: str = Form(...),
    currency: Currency = Form(...),
    db: Session = Depends(get_db)
):
    """
    Add voucher codes to pool
    """
    coupon = CouponPool(
        retailer=retailer,
        denomination=denomination,
        voucher_code=voucher_code,
        expiry_date=expiry_date,
        country=country,
        currency=currency
    )
    db.add(coupon)
    db.commit()
    
    return {"success": True, "message": "Coupon added to pool"}

# Database initialization
Base.metadata.create_all(bind=engine)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)