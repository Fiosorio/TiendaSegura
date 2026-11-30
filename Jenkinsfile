pipeline {
    agent any

    environment {
        IMAGE_NAME = "tiendasegura"
        CONTAINER_NAME = "tiendasegura-app"
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Analisis SAST (Bandit)') {
            steps {
                bat '''
                    docker run --rm -v "%WORKSPACE%:/src" -w /src python:3.11-slim sh -c "pip install --quiet bandit && bandit -r app.py -f txt -o bandit-report.txt || true"
                    type bandit-report.txt
                '''
            }
        }

        stage('Construccion Docker') {
            steps {
                bat "docker build -t %IMAGE_NAME%:latest ."
            }
        }

        stage('Despliegue') {
            steps {
                bat '''
                    docker rm -f %CONTAINER_NAME% || exit 0
                    docker run -d --name %CONTAINER_NAME% -p 5000:5000 -e DEBUG_METRICS=1 %IMAGE_NAME%:latest
                '''
                sleep 6
                bat "curl -f http://localhost:5000/health"
            }
        }

        stage('Pruebas DAST (OWASP ZAP)') {
            steps {
                bat '''
                    docker run --rm -v "%WORKSPACE%:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000 -r zap_report.html || exit 0
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'zap_report.html, bandit-report.txt', allowEmptyArchive: true
        }
    }
}
