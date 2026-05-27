import requests
import json
import sys

def stream_threat_analysis(raw_log):
    """
    Establishes a programmatic connection to the containerized local AI engine,
    transmits telemetry payloads, and streams the threat analysis response.
    """
    # Ollama local REST API endpoint configuration
    api_url = "http://localhost:11434/api/generate"
    
    # Define the execution payload context
    payload = {
        "model": "llama3",
        "prompt": f"You are an enterprise SOC Analyst. Critically analyze this raw security log entry for tactical indicators of compromise, anomalous attributes, and suggest precise infrastructure mitigation steps: '{raw_log}'",
        "stream": True
    }
    
    print(f"\n📡 Transmitting log telemetry payload to engine container...")
    print(f"🤖 Automated SOC Analyst Evaluation In-Progress:\n" + "="*50 + "\n")
    
    try:
        # Establish a persistent stream connection via HTTP POST
        response = requests.post(api_url, json=payload, stream=True)
        response.raise_for_status()
        
        # Iterate over the data chunks as the network streams them
        for line in response.iter_lines():
            if line:
                # Parse individual JSON chunk configurations
                chunk = json.loads(line.decode('utf-8'))
                token = chunk.get("response", "")
                # Print tokens instantly to create a rolling terminal stream output
                sys.stdout.write(token)
                sys.stdout.flush()
                
        print("\n\n" + "="*50 + "\n🏁 Local automated analysis cycle complete.")
        
    except requests.exceptions.ConnectionError:
        print("\n❌ Execution Error: Unable to connect to the local AI engine.")
        print("💡 Verification step: Ensure your container is running by executing 'docker ps'.")
    except Exception as e:
        print(f"\n❌ Unexpected runtime error encountered: {e}")

if __name__ == "__main__":
    # Sample real-world credential dumping / persistence alert log footprint
    sample_malicious_log = (
        "2026-05-27 13:45:10 UTC - Alert: Unauthorized local security group modification. "
        "User 'svc-backdoor' added account 'malicious_admin' to the local Administrators group. "
        "Source Process: C:\\Windows\\System32\\cmd.exe"
    )
    
    stream_threat_analysis(sample_malicious_log)