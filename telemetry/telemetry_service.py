from fastapi import FastAPI
import psutil
import platform
import socket
from datetime import datetime

app = FastAPI(title="AI-SOC Endpoint Telemetry")


@app.get("/metrics")
def metrics():

    disk = psutil.disk_usage("C:\\")

    return {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "platform_version": platform.release(),

        "cpu": round(psutil.cpu_percent(interval=1), 1),
        "ram": round(psutil.virtual_memory().percent, 1),
        "disk": round(disk.percent, 1),

        "boot_time": datetime.fromtimestamp(
            psutil.boot_time()
        ).isoformat(),

        "ip": socket.gethostbyname(socket.gethostname())
    }