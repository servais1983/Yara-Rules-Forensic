#!/usr/bin/env python3
"""
Cortex XDR Yara Rules Deployment Script
Author: Forensic Team
Version: 1.0
Description: Automated deployment of Yara rules to Cortex XDR endpoints
"""

import requests
import json
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional
import logging

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cortex_yara_deployment.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

class CortexYaraDeployment:
    def __init__(self, api_key: str, fqdn: str, verify_ssl: bool = True):
        """
        Initialise le client Cortex XDR
        
        Args:
            api_key: Clé API Cortex XDR
            fqdn: Nom de domaine complet du serveur Cortex XDR
            verify_ssl: Vérification SSL (désactiver pour les environnements de test)
        """
        self.api_key = api_key
        self.base_url = f"https://{fqdn}"
        self.verify_ssl = verify_ssl
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "CortexYaraDeployment/1.0"
        }
        
        # Test de connexion
        self._test_connection()
    
    def _test_connection(self) -> bool:
        """Teste la connexion à l'API Cortex XDR"""
        try:
            response = requests.get(
                f"{self.base_url}/public_api/v1/endpoints/get_endpoints",
                headers=self.headers,
                verify=self.verify_ssl,
                timeout=30
            )
            response.raise_for_status()
            logger.info("Connexion à Cortex XDR établie avec succès")
            return True
        except requests.exceptions.RequestException as e:
            logger.error(f"Erreur de connexion à Cortex XDR: {e}")
            raise
    
    def upload_rule_package(self, rule_package_path: str) -> Dict:
        """
        Upload du package de règles Yara
        
        Args:
            rule_package_path: Chemin vers le package de règles
            
        Returns:
            Réponse de l'API avec l'ID du package uploadé
        """
        try:
            if not os.path.exists(rule_package_path):
                raise FileNotFoundError(f"Package de règles non trouvé: {rule_package_path}")
            
            # Lecture du fichier
            with open(rule_package_path, 'rb') as f:
                files = {'file': (os.path.basename(rule_package_path), f, 'application/octet-stream')}
                
                response = requests.post(
                    f"{self.base_url}/public_api/v1/endpoint_management/upload_yara_rules",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    files=files,
                    verify=self.verify_ssl,
                    timeout=60
                )
                response.raise_for_status()
                
                result = response.json()
                logger.info(f"Package de règles uploadé avec succès: {result.get('rule_id', 'N/A')}")
                return result
                
        except Exception as e:
            logger.error(f"Erreur lors de l'upload du package: {e}")
            raise
    
    def create_scan_policy(self, scan_policy: Dict) -> Dict:
        """
        Création d'une policy de scan Yara
        
        Args:
            scan_policy: Configuration de la policy
            
        Returns:
            Réponse de l'API avec l'ID de la policy créée
        """
        try:
            policy_data = {
                "policy_name": scan_policy["policy_name"],
                "description": scan_policy["description"],
                "enabled": scan_policy["enabled"],
                "scan_settings": scan_policy["scan_settings"],
                "target_criteria": scan_policy["target_criteria"],
                "response_actions": scan_policy["response_actions"]
            }
            
            response = requests.post(
                f"{self.base_url}/public_api/v1/endpoint_management/create_yara_scan_policy",
                headers=self.headers,
                json=policy_data,
                verify=self.verify_ssl,
                timeout=30
            )
            response.raise_for_status()
            
            result = response.json()
            logger.info(f"Policy de scan créée avec succès: {result.get('policy_id', 'N/A')}")
            return result
            
        except Exception as e:
            logger.error(f"Erreur lors de la création de la policy: {e}")
            raise
    
    def deploy_yara_rules(self, rule_package_path: str) -> Dict:
        """
        Déploiement optimisé des règles Yara
        
        Args:
            rule_package_path: Chemin vers le package de règles
            
        Returns:
            Résultat du déploiement
        """
        logger.info("Début du déploiement des règles Yara")
        
        # 1. Upload du package de règles
        upload_result = self.upload_rule_package(rule_package_path)
        
        # 2. Création de la policy de scan
        scan_policy = {
            "policy_name": "Forensic_Yara_Advanced",
            "description": "Règles Yara forensiques professionnelles",
            "enabled": True,
            "scan_settings": {
                "scan_memory": True,
                "scan_files": True,
                "real_time_protection": True,
                "scheduled_scan": {
                    "frequency": "daily",
                    "time": "02:00",
                    "full_scan_weekly": True
                }
            },
            "target_criteria": {
                "os_types": ["windows", "linux", "macos"],
                "endpoint_groups": ["production", "development"],
                "exclusions": [
                    "C:\\Windows\\System32\\*.exe",
                    "/usr/bin/*",
                    "/System/Library/*"
                ]
            },
            "response_actions": {
                "auto_quarantine": True,
                "alert_severity": "high",
                "create_incident": True,
                "custom_script_execution": {
                    "enabled": True,
                    "script_path": "/scripts/yara_response.ps1"
                }
            }
        }
        
        policy_result = self.create_scan_policy(scan_policy)
        
        return {
            "upload_result": upload_result,
            "policy_result": policy_result,
            "deployment_time": datetime.now().isoformat(),
            "status": "success"
        }
    
    def create_behavioral_rules(self) -> Dict:
        """
        Création de règles comportementales Cortex XDR intégrées
        
        Returns:
            Résultat de la création des règles comportementales
        """
        logger.info("Création des règles comportementales")
        
        behavioral_rules = [
            {
                "rule_name": "Yara_Critical_Detection_Correlation",
                "description": "Corrélation des détections Yara critiques avec comportement",
                "severity": "high",
                "mitre_techniques": ["T1055", "T1027", "T1041"],
                "conditions": {
                    "and": [
                        {
                            "event_type": "yara_detection",
                            "rule_name": {"contains": ["APT", "Bootkit", "Process_Hollowing"]}
                        },
                        {
                            "or": [
                                {"process_creation": {"parent_process": "explorer.exe"}},
                                {"network_connection": {"destination_port": [80, 443, 53]}},
                                {"registry_modification": {"key_path": {"contains": "Run"}}}
                            ]
                        }
                    ]
                },
                "actions": {
                    "isolate_endpoint": True,
                    "kill_process": True,
                    "collect_artifacts": ["memory_dump", "process_tree", "network_connections"],
                    "notify_soc": True
                }
            }
        ]
        
        try:
            response = requests.post(
                f"{self.base_url}/public_api/v1/endpoint_management/create_behavioral_rule",
                headers=self.headers,
                json={"rules": behavioral_rules},
                verify=self.verify_ssl,
                timeout=30
            )
            response.raise_for_status()
            
            result = response.json()
            logger.info(f"Règles comportementales créées: {len(behavioral_rules)} règles")
            return result
            
        except Exception as e:
            logger.error(f"Erreur lors de la création des règles comportementales: {e}")
            raise
    
    def setup_advanced_analytics(self) -> Dict:
        """
        Configuration analytics avancées
        
        Returns:
            Résultat de la configuration analytics
        """
        logger.info("Configuration des analytics avancées")
        
        analytics_config = {
            "ml_models": {
                "anomaly_detection": {
                    "enabled": True,
                    "sensitivity": "high",
                    "baseline_period": 30  # days
                },
                "threat_hunting": {
                    "enabled": True,
                    "correlation_rules": [
                        "yara_detection_clustering",
                        "temporal_pattern_analysis",
                        "cross_endpoint_correlation"
                    ]
                }
            },
            "custom_indicators": {
                "yara_rule_metadata": True,
                "file_entropy_analysis": True,
                "behavioral_scoring": True
            }
        }
        
        try:
            response = requests.post(
                f"{self.base_url}/public_api/v1/analytics/configure",
                headers=self.headers,
                json=analytics_config,
                verify=self.verify_ssl,
                timeout=30
            )
            response.raise_for_status()
            
            result = response.json()
            logger.info("Analytics avancées configurées avec succès")
            return result
            
        except Exception as e:
            logger.error(f"Erreur lors de la configuration analytics: {e}")
            raise
    
    def get_deployment_status(self) -> Dict:
        """
        Récupération du statut de déploiement
        
        Returns:
            Statut du déploiement
        """
        try:
            response = requests.get(
                f"{self.base_url}/public_api/v1/endpoint_management/get_yara_deployment_status",
                headers=self.headers,
                verify=self.verify_ssl,
                timeout=30
            )
            response.raise_for_status()
            
            return response.json()
            
        except Exception as e:
            logger.error(f"Erreur lors de la récupération du statut: {e}")
            raise

def main():
    """Fonction principale"""
    # Configuration
    API_KEY = os.getenv("CORTEX_API_KEY")
    FQDN = os.getenv("CORTEX_FQDN")
    RULE_PACKAGE_PATH = os.getenv("YARA_RULE_PACKAGE", "forensic_rules/compiled/forensic_rules.yarac")
    
    if not API_KEY or not FQDN:
        logger.error("Variables d'environnement CORTEX_API_KEY et CORTEX_FQDN requises")
        sys.exit(1)
    
    try:
        # Initialisation du client
        client = CortexYaraDeployment(API_KEY, FQDN)
        
        # Déploiement des règles Yara
        deployment_result = client.deploy_yara_rules(RULE_PACKAGE_PATH)
        logger.info(f"Déploiement terminé: {deployment_result}")
        
        # Création des règles comportementales
        behavioral_result = client.create_behavioral_rules()
        logger.info(f"Règles comportementales créées: {behavioral_result}")
        
        # Configuration analytics
        analytics_result = client.setup_advanced_analytics()
        logger.info(f"Analytics configurées: {analytics_result}")
        
        # Statut final
        status = client.get_deployment_status()
        logger.info(f"Statut final du déploiement: {status}")
        
        print("✅ Déploiement Cortex XDR terminé avec succès!")
        
    except Exception as e:
        logger.error(f"Erreur lors du déploiement: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
