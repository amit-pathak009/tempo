#!/bin/bash
# BXSS Framework - Setup and Test Helper Script

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Functions
print_header() {
    echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║${NC}  🎯 BXSS Framework - Setup & Test Helper              ${BLUE}║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

print_success() {
    echo -e "${GREEN}✅ $1${NC}"
}

print_error() {
    echo -e "${RED}❌ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

check_python() {
    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version | awk '{print $2}')
        print_success "Python 3 found: $PYTHON_VERSION"
        return 0
    else
        print_error "Python 3 not found. Please install Python 3.8 or higher."
        return 1
    fi
}

check_pip() {
    if command -v pip3 &> /dev/null; then
        print_success "pip3 found"
        return 0
    else
        print_error "pip3 not found. Please install pip."
        return 1
    fi
}

install_dependencies() {
    print_info "Installing Python dependencies..."
    pip3 install -r requirements.txt
    print_success "Python dependencies installed"
}

check_optional_tools() {
    echo ""
    print_info "Checking optional tools..."
    
    # Check Arjun
    if command -v arjun &> /dev/null; then
        print_success "Arjun installed"
    else
        print_warning "Arjun not found (optional - for parameter discovery)"
        echo "          Install with: pip3 install arjun"
    fi
    
    # Check FFUF
    if command -v ffuf &> /dev/null; then
        print_success "FFUF installed"
    else
        print_warning "FFUF not found (optional - for parameter fuzzing)"
        echo "          Install with: go install github.com/ffuf/ffuf/v2@latest"
    fi
    
    # Check Go (for FFUF)
    if command -v go &> /dev/null; then
        GO_VERSION=$(go version | awk '{print $3}')
        print_success "Go installed: $GO_VERSION"
    else
        print_warning "Go not found (needed for FFUF)"
        echo "          Download from: https://golang.org/dl/"
    fi
}

create_directories() {
    print_info "Creating directories..."
    mkdir -p results logs
    print_success "Directories created: results/, logs/"
}

run_test() {
    echo ""
    print_header
    print_info "Running test mode..."
    echo ""
    
    # Create test target file
    echo "http://httpbin.org/post" > test_targets.txt
    print_info "Created test_targets.txt"
    
    # Run basic test
    print_info "Running basic test with httpbin.org..."
    python3 bxss_advanced.py \
        --target "http://httpbin.org/post" \
        --params "test,comment" \
        --listen \
        --port 9000 \
        --threads 2 \
        --verbose &
    
    BXSS_PID=$!
    
    # Wait a bit for server to start
    sleep 3
    
    print_success "Test completed! Check results/ directory"
    print_info "Press Ctrl+C to stop the callback server"
    
    # Wait for background process
    wait $BXSS_PID
    
    # Cleanup
    rm -f test_targets.txt
}

show_examples() {
    echo ""
    print_header
    print_info "Common Usage Examples:"
    echo ""
    
    echo "1️⃣  Basic test with known parameters:"
    echo "   python3 bxss_advanced.py --target https://example.com/contact \\"
    echo "       --params \"name,email,message\" --callback-domain your.xss.ht"
    echo ""
    
    echo "2️⃣  Auto-discover parameters:"
    echo "   python3 bxss_advanced.py --target https://example.com/form \\"
    echo "       --fuzz-params --callback-domain your.xss.ht"
    echo ""
    
    echo "3️⃣  Test API with JSON:"
    echo "   python3 bxss_advanced.py --target https://api.example.com/feedback \\"
    echo "       --json --params \"comment\" --callback-domain your.xss.ht"
    echo ""
    
    echo "4️⃣  Test with local callback:"
    echo "   python3 bxss_advanced.py --target https://example.com/submit \\"
    echo "       --listen --port 9000 --params \"message\""
    echo ""
    
    echo "5️⃣  Advanced test with proxy:"
    echo "   python3 bxss_advanced.py --urls-file targets.txt --fuzz-params \\"
    echo "       --proxy http://127.0.0.1:8080 --callback-domain your.xss.ht"
    echo ""
}

# Main menu
main_menu() {
    print_header
    
    echo "Select an option:"
    echo ""
    echo "  1) 🔧 Install dependencies"
    echo "  2) ✅ Check installation"
    echo "  3) 🧪 Run test mode"
    echo "  4) 📚 Show examples"
    echo "  5) 🚀 Quick start"
    echo "  6) ❌ Exit"
    echo ""
    
    read -p "Enter choice [1-6]: " choice
    
    case $choice in
        1)
            check_python || exit 1
            check_pip || exit 1
            install_dependencies
            create_directories
            check_optional_tools
            echo ""
            print_success "Setup complete!"
            ;;
        2)
            check_python || exit 1
            check_pip || exit 1
            check_optional_tools
            echo ""
            print_success "Installation check complete!"
            ;;
        3)
            run_test
            ;;
        4)
            show_examples
            ;;
        5)
            echo ""
            print_info "Quick Start Guide:"
            echo ""
            echo "Step 1: Get a callback domain (e.g., from xss.ht)"
            echo "Step 2: Run a basic test:"
            echo ""
            echo "python3 bxss_advanced.py \\"
            echo "    --target YOUR_TARGET_URL \\"
            echo "    --params \"name,email,message\" \\"
            echo "    --callback-domain YOUR_CALLBACK_DOMAIN"
            echo ""
            print_warning "⚠️  Make sure you have authorization to test!"
            ;;
        6)
            print_info "Goodbye!"
            exit 0
            ;;
        *)
            print_error "Invalid option"
            exit 1
            ;;
    esac
}

# Run main menu
if [ $# -eq 0 ]; then
    main_menu
else
    case "$1" in
        install|setup)
            check_python || exit 1
            check_pip || exit 1
            install_dependencies
            create_directories
            check_optional_tools
            ;;
        check)
            check_python || exit 1
            check_pip || exit 1
            check_optional_tools
            ;;
        test)
            run_test
            ;;
        examples)
            show_examples
            ;;
        *)
            echo "Usage: $0 {install|check|test|examples}"
            echo "   or run without arguments for interactive menu"
            exit 1
            ;;
    esac
fi
