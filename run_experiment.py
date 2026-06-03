#!/usr/bin/env python3

import subprocess
import time
import sys
import threading
from syn_detector import AdaptiveSYNDetector
from syn_attacker import SYNFloodSimulator

def run_detector(duration=300):
    # ruleaza detectorul in thread separat
    try:
        print("[DETECTOR] Starting...")
        detector = AdaptiveSYNDetector(window_size=60, sensitivity=3.0)
        detector.start_monitoring(duration=duration)
    except Exception as e:
        print(f"[ERROR] Detector error: {e}")
        import traceback
        traceback.print_exc()

def run_attacker():
    # ruleaza atacatorul dupa delay
    try:
        print("[ATTACKER] Waiting 20s for detector initialization...")
        time.sleep(20)
        
        print("[ATTACKER] Starting attack sequence...")
        simulator = SYNFloodSimulator(target_ip="127.0.0.1", target_port=80)
        simulator.run_attack_sequence()
    except Exception as e:
        print(f"[ERROR] Attacker error: {e}")
        import traceback
        traceback.print_exc()

def main():
    # functie principala pentru experimentul complet
    print("\n" + "="*70)
    print("  EXPERIMENT COMPLET: DETECTARE + SIMULARE ATAC")
    print("="*70)
    print("\nVa rula:")
    print("  - Detector adaptiv (5 minute)")
    print("  - Simulator atacuri (3 faze)")
    print("\nAsteaptati finalizarea completa...")
    print("="*70 + "\n")
    
    # pornire detector in thread
    detector_thread = threading.Thread(target=run_detector, args=(300,))
    detector_thread.daemon = False
    detector_thread.start()
    
    # pornire atacator in thread separat
    attacker_thread = threading.Thread(target=run_attacker)
    attacker_thread.daemon = False
    attacker_thread.start()
    
    # asteptare finalizare
    try:
        detector_thread.join()
        attacker_thread.join()
    except KeyboardInterrupt:
        print("\n[STOP] Experiment intrerupt de utilizator")
        sys.exit(1)
    
    print("\n" + "="*70)
    print("  EXPERIMENT FINALIZAT!")
    print("="*70)
    print("\n Verifica:")
    print("  - Folderul 'data/' pentru CSV si JSON")
    print("  - Folderul 'charts/' pentru grafice\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[EXIT] Experiment anulat")
        sys.exit(1)
    except Exception as e:
        print(f"\n[ERROR] Eroare: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)