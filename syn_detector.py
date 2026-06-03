#!/usr/bin/env python3

from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time
import json
import csv
import numpy as np
from datetime import datetime
import os
import subprocess

class AdaptiveSYNDetector:
    
    def __init__(self, window_size=60, sensitivity=3.0):
        # parametri configurabili pentru detectie
        self.window_size = window_size
        self.sensitivity = sensitivity
        self.capture_duration = 300
        
        # structuri pentru stocarea timestamp-urilor per IP
        self.syn_counts = defaultdict(list)
        self.timestamps = defaultdict(list)
        
        # variabile pentru baseline adaptiv
        self.baseline_mean = 0.0
        self.baseline_std = 0.0
        self.adaptive_threshold = 0.0
        
        self.attack_log = []
        
        # contoare globale
        self.total_packets = 0
        self.unique_ips = set()
        
        self.metrics_history = []
        
        # creare directoare pentru output
        os.makedirs('data', exist_ok=True)
        os.makedirs('charts', exist_ok=True)
        os.makedirs('logs', exist_ok=True)
    
    def process_packet(self, packet):
        # procesare pachet capturat
        try:
            if packet.haslayer(TCP) and packet.haslayer(IP):
                tcp_layer = packet[TCP]
                
                # verificare flag SYN fara ACK
                if tcp_layer.flags.S and not tcp_layer.flags.A:
                    src_ip = packet[IP].src
                    timestamp = time.time()
                    
                    # salvare timestamp
                    self.syn_counts[src_ip].append(timestamp)
                    self.timestamps[src_ip].append(timestamp)
                    self.total_packets += 1
                    self.unique_ips.add(src_ip)
                    
                    # eliminare timestamp-uri in afara ferestrei de analiza
                    current_time = time.time()
                    self.syn_counts[src_ip] = [
                        t for t in self.syn_counts[src_ip] 
                        if current_time - t <= self.window_size
                    ]
                    
                    # analiza IP daca exista suficiente pachete
                    if len(self.syn_counts[src_ip]) >= 5:
                        self.analyze_source_ip(src_ip)
                    
                    # actualizare baseline periodic
                    if self.total_packets % 20 == 0:
                        self.update_baseline()
                    
                    if self.total_packets % 100 == 0:
                        print(f"[DEBUG] Capturate {self.total_packets} pachete, {len(self.unique_ips)} IP-uri")
                        
        except Exception as e:
            print(f"[ERROR] Eroare procesare pachet: {e}")
    
    def update_baseline(self):
        # recalculare baseline in functie de traficul curent
        try:
            current_time = time.time()
            rates = []
            
            # calculare rata pentru fiecare IP activ
            for ip, timestamps in self.syn_counts.items():
                recent_timestamps = [
                    t for t in timestamps 
                    if current_time - t <= self.window_size
                ]
                
                if len(recent_timestamps) > 0:
                    rate = len(recent_timestamps) / self.window_size
                    rates.append(rate)
            
            if len(rates) >= 1:
                self.baseline_mean = np.mean(rates)
                self.baseline_std = np.std(rates)
                self.adaptive_threshold = self.baseline_mean + (self.sensitivity * self.baseline_std)
                
                print(f"[INFO] Baseline actualizat: {self.baseline_mean:.2f} ± {self.baseline_std:.2f}")
                print(f"[INFO] Prag adaptiv: {self.adaptive_threshold:.2f} pachete/s")
                
        except Exception as e:
            print(f"[ERROR] Eroare actualizare baseline: {e}")
    
    def analyze_source_ip(self, ip_address):
        # analiza comportament IP pentru detectie atac
        current_time = time.time()
        
        recent_timestamps = [
            t for t in self.syn_counts[ip_address]
            if current_time - t <= self.window_size
        ]
        
        if len(recent_timestamps) < 10:
            return
        
        # calculare metrici
        packet_count = len(recent_timestamps)
        time_span = current_time - min(recent_timestamps)
        syn_rate = packet_count / max(time_span, 1)
        
        # calculare interval mediu intre pachete
        if len(recent_timestamps) > 1:
            intervals = np.diff(sorted(recent_timestamps))
            avg_interval = np.mean(intervals)
            interval_std = np.std(intervals)
        else:
            avg_interval = 0
            interval_std = 0
        
        # calculare scor de risc
        risk_score = self.calculate_risk_score(
            syn_rate, packet_count, avg_interval, interval_std
        )
        
        # salvare metrici pentru export
        self.metrics_history.append({
            'timestamp': datetime.now().isoformat(),
            'ip': ip_address,
            'syn_rate': syn_rate,
            'packet_count': packet_count,
            'risk_score': risk_score,
            'baseline_mean': self.baseline_mean,
            'threshold': self.adaptive_threshold
        })
        
        # detectare atac bazat pe scor
        if risk_score > 60:
            threat_level = "SEVERE" if risk_score > 80 else "MODERATE"
            
            print("\n" + "="*70)
            print(f"🚨 [{threat_level}] ATAC SYN FLOOD DETECTAT!")
            print("="*70)
            print(f"  Source IP: {ip_address}")
            print(f"  Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"  Rata SYN: {syn_rate:.2f} pachete/secunda")
            print(f"  Pachete totale: {packet_count}")
            print(f"  Interval mediu: {avg_interval*1000:.2f} ms")
            print(f"  Scor Risc: {risk_score:.2f}/100")
            print(f"  Baseline: {self.baseline_mean:.2f} ± {self.baseline_std:.2f}")
            print(f"  Prag adaptiv: {self.adaptive_threshold:.2f}")
            print("="*70)
            
            # blocare folosind iptables
            try:
                # verificare reguli existente
                check_cmd = ['sudo', 'iptables', '-L', 'INPUT', '-n', '-v']
                result = subprocess.run(check_cmd, capture_output=True, text=True)
                
                lines_with_ip = [line for line in result.stdout.split('\n') if ip_address in line]
                
                has_drop_rule = any('DROP' in line for line in lines_with_ip)
                has_accept_rule = any('ACCEPT' in line and 'limit' in line for line in lines_with_ip)
                
                if threat_level == "SEVERE":
                    if has_drop_rule:
                        print(f"  ⚠ IP deja blocat complet (DROP existent)")
                        block_method = "ALREADY_BLOCKED_DROP"
                    elif has_accept_rule:
                        # upgrade de la rate limiting la blocare completa
                        del_cmd = ['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, 
                                   '-m', 'limit', '--limit', '10/sec', '-j', 'ACCEPT']
                        subprocess.run(del_cmd, capture_output=True)
                        
                        add_cmd = ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
                        subprocess.run(add_cmd, check=True, capture_output=True, text=True)
                        print(f"   UPGRADE: Rate limiting → BLOCARE PERMANENTA")
                        block_method = "UPGRADED_TO_DROP"
                    else:
                        cmd = ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
                        subprocess.run(cmd, check=True, capture_output=True, text=True)
                        print(f"   BLOCARE PERMANENTA aplicata via iptables")
                        block_method = "DROP"
                
                elif threat_level == "MODERATE":
                    if has_drop_rule or has_accept_rule:
                        print(f"  ⚠ IP deja blocat (regula existenta)")
                        block_method = "ALREADY_BLOCKED"
                    else:
                        # aplicare rate limiting
                        cmd = ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, 
                               '-m', 'limit', '--limit', '10/sec', '-j', 'ACCEPT']
                        subprocess.run(cmd, check=True, capture_output=True, text=True)
                        print(f"   RATE LIMITING aplicat via iptables (10 pkt/sec)")
                        block_method = "RATE_LIMIT"
                    
            except subprocess.CalledProcessError as e:
                print(f"  ⚠ Blocare iptables esuata: {e}")
                block_method = "FAILED"
            except Exception as e:
                print(f"  ⚠ Eroare iptables: {e}")
                block_method = "ERROR"
            
            # salvare informatie atac
            attack_info = {
                'timestamp': datetime.now().isoformat(),
                'source_ip': ip_address,
                'threat_level': threat_level,
                'syn_rate': syn_rate,
                'packet_count': packet_count,
                'risk_score': risk_score,
                'avg_interval_ms': avg_interval * 1000,
                'baseline_mean': self.baseline_mean,
                'baseline_std': self.baseline_std,
                'adaptive_threshold': self.adaptive_threshold,
                'block_method': block_method
            }
            
            self.attack_log.append(attack_info)
    
    def calculate_risk_score(self, syn_rate, packet_count, avg_interval, interval_std):
        # calcul scor de risc pe baza mai multor factori
        score = 0.0
        
        # factor 1: rata de pachete (0-40 puncte)
        if syn_rate > 100:
            score += 40
        elif syn_rate > 40:
            score += 35
        elif syn_rate > 20:
            score += 25
        elif syn_rate > 10:
            score += 15
        elif syn_rate > 5:
            score += 10
        
        # factor 2: volum total (0-20 puncte)
        if packet_count > 500:
            score += 20
        elif packet_count > 200:
            score += 15
        elif packet_count > 100:
            score += 10
        elif packet_count > 50:
            score += 5
        
        # factor 3: regularitate (0-20 puncte)
        # intervale foarte regulate indica posibil bot
        if avg_interval > 0 and interval_std < 0.01:
            score += 20
        elif interval_std < 0.05:
            score += 10
        elif interval_std < 0.1:
            score += 5
        
        # factor 4: comparatie cu baseline (0-20 puncte)
        if self.baseline_mean > 0 and self.baseline_std > 0:
            deviation = (syn_rate - self.baseline_mean) / max(self.baseline_std, 1)
            if deviation > 5:
                score += 20
            elif deviation > 3:
                score += 15
            elif deviation > 2:
                score += 10
            elif deviation > 1:
                score += 5
        else:
            # fallback pe prag absolut daca baseline nu e disponibil
            if syn_rate > 30:
                score += 20
            elif syn_rate > 15:
                score += 15
            elif syn_rate > 8:
                score += 10
            elif syn_rate > 5:
                score += 5
        
        return min(score, 100)
    
    def start_monitoring(self, duration=300):
        # pornire monitorizare trafic
        self.capture_duration = duration
        
        print("\n" + "="*70)
        print("  SISTEM ADAPTIV DE DETECTARE ATACURI SYN FLOOD")
        print("="*70)
        print(f"  Fereastra analiza: {self.window_size} secunde")
        print(f"  Sensibilitate: {self.sensitivity} sigma")
        print(f"  Status: ACTIV - Monitorizare pe localhost")
        print("="*70)
        
        start_time = time.time()
        
        print(f"\n[START] Monitorizare activa pentru {duration} secunde...")
        print("[INFO] Captare pachete pe interfata LOOPBACK (127.0.0.1)")
        print("[INFO] Apasa Ctrl+C pentru oprire\n")
        
        try:
            # captura pachete cu filtrare
            sniff(iface="lo",
                  prn=self.process_packet,
                  store=False,
                  lfilter=lambda pkt: (pkt.haslayer(TCP) and pkt.haslayer(IP) and 
                                       pkt[TCP].flags.S and not pkt[TCP].flags.A),
                  timeout=duration)
                  
        except KeyboardInterrupt:
            print("\n[STOP] Monitorizare oprita de utilizator")
        except Exception as e:
            print(f"\n[ERROR] Eroare captura: {e}")
            import traceback
            traceback.print_exc()
        
        elapsed = time.time() - start_time
        
        self.print_summary(elapsed)
        self.export_results()
    
    def print_summary(self, duration):
        # afisare rezumat sesiune
        print("\n" + "="*70)
        print("  REZUMAT SESIUNE MONITORIZARE")
        print("="*70)
        print(f"  Durata: {duration:.1f} secunde")
        print(f"  Pachete SYN analizate: {self.total_packets}")
        print(f"  IP-uri unice: {len(self.unique_ips)}")
        print(f"  Atacuri detectate: {len(self.attack_log)}")
        print(f"  Baseline final: {self.baseline_mean:.2f} ± {self.baseline_std:.2f}")
        print(f"  Prag adaptiv: {self.adaptive_threshold:.2f}")
        print("="*70)
    
    def export_results(self):
        # export rezultate in JSON si CSV
        print("\n[EXPORT] Salvare rezultate...")
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # salvare atacuri in JSON
        json_file = f'data/attacks_{timestamp}.json'
        with open(json_file, 'w') as f:
            json.dump(self.attack_log, f, indent=2)
        print(f" Atacuri salvate: {json_file}")
        
        # salvare metrici in CSV
        if len(self.metrics_history) > 0:
            csv_file = f'data/metrics_{timestamp}.csv'
            with open(csv_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=self.metrics_history[0].keys())
                writer.writeheader()
                writer.writerows(self.metrics_history)
            print(f" Metrici salvate: {csv_file}")
            
            self.generate_charts(timestamp)
        else:
            print("[WARNING] Date insuficiente pentru grafice (minim 10 puncte)")
    
    def generate_charts(self, timestamp):
        # generare grafice de analiza
        try:
            import matplotlib
            matplotlib.use('Agg')
            import matplotlib.pyplot as plt
            
            if len(self.metrics_history) < 10:
                return
            
            times = [i for i in range(len(self.metrics_history))]
            syn_rates = [m['syn_rate'] for m in self.metrics_history]
            risk_scores = [m['risk_score'] for m in self.metrics_history]
            
            fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 8))
            
            # grafic rata SYN
            ax1.plot(times, syn_rates, 'b-', linewidth=1.5, label='Rata SYN')
            if self.baseline_mean > 0:
                ax1.axhline(y=self.adaptive_threshold, color='r', 
                           linestyle='--', label='Prag Adaptiv')
            ax1.set_xlabel('Timp (esantioane)')
            ax1.set_ylabel('Pachete SYN/secunda')
            ax1.set_title('Evolutia Ratei de Pachete SYN')
            ax1.legend()
            ax1.grid(True, alpha=0.3)
            
            # grafic scor risc
            ax2.plot(times, risk_scores, 'r-', linewidth=1.5)
            ax2.axhline(y=60, color='orange', linestyle='--', label='Prag MODERATE')
            ax2.axhline(y=80, color='red', linestyle='--', label='Prag SEVERE')
            ax2.set_xlabel('Timp (esantioane)')
            ax2.set_ylabel('Scor Risc')
            ax2.set_title('Evolutia Scorului de Risc')
            ax2.legend()
            ax2.grid(True, alpha=0.3)
            
            plt.tight_layout()
            chart_file = f'charts/analysis_{timestamp}.png'
            plt.savefig(chart_file, dpi=150, bbox_inches='tight')
            plt.close()
            
            print(f" Grafice generate: {chart_file}")
            
        except Exception as e:
            print(f"[WARNING] Nu s-au putut genera grafice: {e}")


if __name__ == "__main__":
    print("\n" + "="*70)
    print("  DETECTOR ADAPTIV SYN FLOOD - WSL2 Edition")
    print("="*70)
    print("\nAcest script ruleaza detectorul autonom.")
    print("Pentru experiment complet, foloseste: run_experiment.py\n")
    
    detector = AdaptiveSYNDetector(
        window_size=60,
        sensitivity=3.0
    )
    
    try:
        detector.start_monitoring(duration=300)
        print("\n Monitorizare finalizata cu succes!")
    except KeyboardInterrupt:
        print("\n Monitorizare intrerupta de utilizator")
    except Exception as e:
        print(f"\n Eroare: {e}")
        import traceback
        traceback.print_exc()