
import cv2


def scan_qr_code(image_path):

    # Read uploaded QR image
    image = cv2.imread(image_path)

    if image is None:
        return {
            "success": False,
            "data": None,
            "error": "Unable to read QR image."
        }

    # Create QR detector
    detector = cv2.QRCodeDetector()

    # Detect and decode QR code
    data, points, _ = detector.detectAndDecode(image)

    if not data:
        return {
            "success": False,
            "data": None,
            "error": "No QR code detected in the image."
        }

    return {
        "success": True,
        "data": data,
        "error": None
    }
