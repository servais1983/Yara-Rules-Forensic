#!/bin/bash

# Script de déploiement automatisé pour l'intégration Yara
# Velociraptor & Cortex XDR
# Auteur: Forensic Team
# Version: 1.0

set -e  # Arrêter en cas d'erreur

# Couleurs pour l'affichage
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"
LOG_FILE="$PROJECT_ROOT/deploy.log"

# Fonctions utilitaires
log() {
    echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')] $1${NC}" | tee -a "$LOG_FILE"
}

warn() {
    echo -e "${YELLOW}[$(date +'%Y-%m-%d %H:%M:%S')] WARNING: $1${NC}" | tee -a "$LOG_FILE"
}

error() {
    echo -e "${RED}[$(date +'%Y-%m-%d %H:%M:%S')] ERROR: $1${NC}" | tee -a "$LOG_FILE"
    exit 1
}

info() {
    echo -e "${BLUE}[$(date +'%Y-%m-%d %H:%M:%S')] INFO: $1${NC}" | tee -a "$LOG_FILE"
}

# Vérification des prérequis
check_prerequisites() {
    log "Vérification des prérequis..."
    
    # Vérifier Python
    if ! command -v python3 &> /dev/null; then
        error "Python 3 n'est pas installé"
    fi
    PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
    log "Python version: $PYTHON_VERSION"
    
    # Vérifier Yara
    if ! command -v yara &> /dev/null; then
        error "Yara n'est pas installé"
    fi
    YARA_VERSION=$(yara --version)
    log "Yara version: $YARA_VERSION"
    
    # Vérifier yara-compiler
    if ! command -v yara-compiler &> /dev/null; then
        error "yara-compiler n'est pas installé"
    fi
    
    # Vérifier les variables d'environnement
    if [[ -z "$CORTEX_API_KEY" ]]; then
        error "Variable d'environnement CORTEX_API_KEY non définie"
    fi
    
    if [[ -z "$CORTEX_FQDN" ]]; then
        error "Variable d'environnement CORTEX_FQDN non définie"
    fi
    
    log "Tous les prérequis sont satisfaits"
}

# Installation des dépendances Python
install_python_dependencies() {
    log "Installation des dépendances Python..."
    
    if [[ -f "$PROJECT_ROOT/requirements.txt" ]]; then
        python3 -m pip install --upgrade pip
        python3 -m pip install -r "$PROJECT_ROOT/requirements.txt"
        log "Dépendances Python installées avec succès"
    else
        error "Fichier requirements.txt non trouvé"
    fi
}

# Compilation des règles Yara
compile_yara_rules() {
    log "Compilation des règles Yara..."
    
    # Créer le dossier compiled s'il n'existe pas
    mkdir -p "$PROJECT_ROOT/forensic_rules/compiled"
    
    # Compiler les règles critiques
    if [[ -d "$PROJECT_ROOT/forensic_rules/critical" ]]; then
        log "Compilation des règles critiques..."
        yara-compiler "$PROJECT_ROOT/forensic_rules/critical/"*.yar \
            -o "$PROJECT_ROOT/forensic_rules/compiled/critical.yarac"
    fi
    
    # Compiler les règles élevées
    if [[ -d "$PROJECT_ROOT/forensic_rules/high" ]]; then
        log "Compilation des règles élevées..."
        yara-compiler "$PROJECT_ROOT/forensic_rules/high/"*.yar \
            -o "$PROJECT_ROOT/forensic_rules/compiled/high.yarac"
    fi
    
    # Compiler les règles moyennes
    if [[ -d "$PROJECT_ROOT/forensic_rules/medium" ]]; then
        log "Compilation des règles moyennes..."
        yara-compiler "$PROJECT_ROOT/forensic_rules/medium/"*.yar \
            -o "$PROJECT_ROOT/forensic_rules/compiled/medium.yarac"
    fi
    
    # Compiler toutes les règles ensemble
    log "Compilation de toutes les règles..."
    yara-compiler "$PROJECT_ROOT/forensic_rules/"*/*.yar \
        -o "$PROJECT_ROOT/forensic_rules/compiled/forensic_rules.yarac"
    
    log "Compilation des règles Yara terminée"
}

# Validation des règles compilées
validate_compiled_rules() {
    log "Validation des règles compilées..."
    
    # Vérifier que les fichiers compilés existent
    for rule_file in "$PROJECT_ROOT/forensic_rules/compiled/"*.yarac; do
        if [[ -f "$rule_file" ]]; then
            log "Règle compilée validée: $(basename "$rule_file")"
        else
            error "Règle compilée manquante: $(basename "$rule_file")"
        fi
    done
    
    log "Validation des règles terminée"
}

# Configuration de Velociraptor
setup_velociraptor() {
    log "Configuration de Velociraptor..."
    
    # Vérifier si Velociraptor est installé
    if ! command -v velociraptor &> /dev/null; then
        warn "Velociraptor n'est pas installé. Installation manuelle requise."
        info "Veuillez installer Velociraptor depuis: https://docs.velociraptor.app/"
        return
    fi
    
    # Créer les dossiers nécessaires
    mkdir -p /opt/velociraptor/{data,cache,backups}
    mkdir -p /var/log/velociraptor
    
    # Copier la configuration
    if [[ -f "$PROJECT_ROOT/config/velociraptor_config.yaml" ]]; then
        cp "$PROJECT_ROOT/config/velociraptor_config.yaml" /etc/velociraptor/
        log "Configuration Velociraptor copiée"
    fi
    
    # Copier les artefacts
    if [[ -d "$PROJECT_ROOT/velociraptor_artifacts" ]]; then
        cp -r "$PROJECT_ROOT/velociraptor_artifacts/"* /opt/velociraptor/artifacts/
        log "Artefacts Velociraptor copiés"
    fi
    
    # Définir les permissions
    chown -R velociraptor:velociraptor /opt/velociraptor /var/log/velociraptor 2>/dev/null || true
    
    log "Configuration Velociraptor terminée"
}

# Déploiement Cortex XDR
deploy_cortex_xdr() {
    log "Déploiement Cortex XDR..."
    
    # Vérifier que le script de déploiement existe
    if [[ ! -f "$PROJECT_ROOT/cortex_xdr_scripts/cortex_yara_deployment.py" ]]; then
        error "Script de déploiement Cortex XDR non trouvé"
    fi
    
    # Exécuter le déploiement
    cd "$PROJECT_ROOT"
    python3 cortex_xdr_scripts/cortex_yara_deployment.py
    
    if [[ $? -eq 0 ]]; then
        log "Déploiement Cortex XDR réussi"
    else
        error "Échec du déploiement Cortex XDR"
    fi
}

# Test des règles Yara
test_yara_rules() {
    log "Test des règles Yara..."
    
    # Créer un fichier de test simple
    TEST_FILE="$PROJECT_ROOT/test_sample.exe"
    echo "MZ" > "$TEST_FILE"
    
    # Tester avec les règles compilées
    for rule_file in "$PROJECT_ROOT/forensic_rules/compiled/"*.yarac; do
        if [[ -f "$rule_file" ]]; then
            log "Test de la règle: $(basename "$rule_file")"
            yara "$rule_file" "$TEST_FILE" || true
        fi
    done
    
    # Nettoyer le fichier de test
    rm -f "$TEST_FILE"
    
    log "Test des règles terminé"
}

# Configuration des services
setup_services() {
    log "Configuration des services..."
    
    # Créer le service Velociraptor (systemd)
    if command -v systemctl &> /dev/null; then
        cat > /etc/systemd/system/velociraptor.service << EOF
[Unit]
Description=Velociraptor Server
After=network.target

[Service]
Type=simple
User=velociraptor
Group=velociraptor
ExecStart=/usr/local/bin/velociraptor --config /etc/velociraptor/velociraptor_config.yaml server
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        
        systemctl daemon-reload
        systemctl enable velociraptor
        log "Service Velociraptor configuré"
    fi
    
    # Créer le service de monitoring
    cat > /etc/systemd/system/yara-monitor.service << EOF
[Unit]
Description=Yara Rules Monitor
After=velociraptor.service

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 $PROJECT_ROOT/monitor.py
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF
    
    systemctl daemon-reload
    systemctl enable yara-monitor
    log "Service de monitoring configuré"
}

# Création des scripts utilitaires
create_utility_scripts() {
    log "Création des scripts utilitaires..."
    
    # Script de mise à jour des règles
    cat > "$PROJECT_ROOT/update_rules.sh" << 'EOF'
#!/bin/bash
# Script de mise à jour des règles Yara

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Mise à jour des règles Yara..."

# Compiler les nouvelles règles
yara-compiler "$SCRIPT_DIR/forensic_rules/"*/*.yar \
    -o "$SCRIPT_DIR/forensic_rules/compiled/forensic_rules.yarac"

# Redéployer sur Cortex XDR
cd "$SCRIPT_DIR"
python3 cortex_xdr_scripts/cortex_yara_deployment.py

echo "Mise à jour terminée"
EOF
    
    chmod +x "$PROJECT_ROOT/update_rules.sh"
    
    # Script de monitoring
    cat > "$PROJECT_ROOT/monitor.py" << 'EOF'
#!/usr/bin/env python3
"""
Script de monitoring pour l'intégration Yara
"""

import time
import logging
import subprocess
import json
from pathlib import Path

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/yara-monitor.log'),
        logging.StreamHandler()
    ]
)

def check_velociraptor():
    """Vérifier l'état de Velociraptor"""
    try:
        result = subprocess.run(['systemctl', 'is-active', 'velociraptor'], 
                              capture_output=True, text=True)
        return result.stdout.strip() == 'active'
    except Exception as e:
        logging.error(f"Erreur lors de la vérification Velociraptor: {e}")
        return False

def check_cortex_xdr():
    """Vérifier la connectivité Cortex XDR"""
    try:
        # Test de connectivité simple
        import requests
        response = requests.get(
            f"https://{os.environ.get('CORTEX_FQDN')}/public_api/v1/endpoints/get_endpoints",
            headers={"Authorization": f"Bearer {os.environ.get('CORTEX_API_KEY')}"},
            timeout=30
        )
        return response.status_code == 200
    except Exception as e:
        logging.error(f"Erreur lors de la vérification Cortex XDR: {e}")
        return False

def main():
    """Fonction principale"""
    logging.info("Démarrage du monitoring Yara")
    
    while True:
        # Vérifier Velociraptor
        if not check_velociraptor():
            logging.warning("Velociraptor n'est pas actif")
        
        # Vérifier Cortex XDR
        if not check_cortex_xdr():
            logging.warning("Cortex XDR n'est pas accessible")
        
        # Attendre 5 minutes
        time.sleep(300)

if __name__ == "__main__":
    main()
EOF
    
    chmod +x "$PROJECT_ROOT/monitor.py"
    
    log "Scripts utilitaires créés"
}

# Vérification finale
final_verification() {
    log "Vérification finale..."
    
    # Vérifier les fichiers compilés
    COMPILED_COUNT=$(find "$PROJECT_ROOT/forensic_rules/compiled" -name "*.yarac" | wc -l)
    log "Nombre de fichiers compilés: $COMPILED_COUNT"
    
    # Vérifier les artefacts Velociraptor
    ARTIFACT_COUNT=$(find "$PROJECT_ROOT/velociraptor_artifacts" -name "*.yaml" | wc -l)
    log "Nombre d'artefacts Velociraptor: $ARTIFACT_COUNT"
    
    # Vérifier les scripts Cortex XDR
    SCRIPT_COUNT=$(find "$PROJECT_ROOT/cortex_xdr_scripts" -name "*.py" | wc -l)
    log "Nombre de scripts Cortex XDR: $SCRIPT_COUNT"
    
    log "Vérification finale terminée"
}

# Fonction principale
main() {
    log "=== Déploiement de l'intégration Yara ==="
    log "Répertoire du projet: $PROJECT_ROOT"
    
    # Vérifier les prérequis
    check_prerequisites
    
    # Installer les dépendances
    install_python_dependencies
    
    # Compiler les règles Yara
    compile_yara_rules
    
    # Valider les règles compilées
    validate_compiled_rules
    
    # Configurer Velociraptor
    setup_velociraptor
    
    # Déployer Cortex XDR
    deploy_cortex_xdr
    
    # Tester les règles
    test_yara_rules
    
    # Configurer les services
    setup_services
    
    # Créer les scripts utilitaires
    create_utility_scripts
    
    # Vérification finale
    final_verification
    
    log "=== Déploiement terminé avec succès ==="
    log "Consultez le fichier de log: $LOG_FILE"
    
    echo ""
    echo "🎉 Déploiement réussi !"
    echo ""
    echo "📋 Prochaines étapes:"
    echo "1. Démarrer Velociraptor: systemctl start velociraptor"
    echo "2. Démarrer le monitoring: systemctl start yara-monitor"
    echo "3. Vérifier les logs: tail -f $LOG_FILE"
    echo "4. Accéder à l'interface Velociraptor: https://localhost:8889"
    echo ""
    echo "📚 Documentation: $PROJECT_ROOT/README.md"
    echo "🔧 Scripts utilitaires:"
    echo "   - Mise à jour des règles: $PROJECT_ROOT/update_rules.sh"
    echo "   - Monitoring: $PROJECT_ROOT/monitor.py"
}

# Gestion des arguments
case "${1:-}" in
    --help|-h)
        echo "Usage: $0 [OPTIONS]"
        echo ""
        echo "Options:"
        echo "  --help, -h     Afficher cette aide"
        echo "  --test         Mode test uniquement"
        echo "  --clean        Nettoyer avant déploiement"
        echo ""
        echo "Variables d'environnement requises:"
        echo "  CORTEX_API_KEY    Clé API Cortex XDR"
        echo "  CORTEX_FQDN       Nom de domaine Cortex XDR"
        echo ""
        exit 0
        ;;
    --test)
        log "Mode test activé"
        check_prerequisites
        compile_yara_rules
        validate_compiled_rules
        test_yara_rules
        log "Test terminé"
        exit 0
        ;;
    --clean)
        log "Nettoyage avant déploiement..."
        rm -rf "$PROJECT_ROOT/forensic_rules/compiled"/*
        rm -f "$LOG_FILE"
        log "Nettoyage terminé"
        ;;
esac

# Exécuter le déploiement principal
main "$@"
