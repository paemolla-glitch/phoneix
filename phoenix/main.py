#!/usr/bin/env python3
"""
Main entry point for the Phoenix Bitcoin Puzzle Solver.
Orchestrates initialization, worker management, and graceful shutdown.
"""

import sys
import signal
import logging
import argparse
import time
from pathlib import Path

from config import Config, get_config
from database import Database
from puzzle_manager import PuzzleManager
from search_worker import SearchWorker, WorkerPool
from monitoring import MonitoringDashboard, print_banner, print_startup_info
import utils

# Global references for signal handling
manager = None
workers = None
dashboard = None
db = None
logger = None


def setup_logging(config: Config) -> None:
    """
    Setup logging configuration.

    Args:
        config: Configuration instance
    """
    log_level = getattr(logging, config.get_log_level())
    log_file = config.get_log_file()

    # Create formatters
    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    console_formatter = logging.Formatter(
        '%(levelname)s - %(message)s'
    )

    # Setup root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    # File handler
    try:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(log_level)
        file_handler.setFormatter(file_formatter)
        root_logger.addHandler(file_handler)
    except Exception as e:
        print(f"Warning: Could not create log file {log_file}: {e}")

    # Console handler (only for WARNING and above to avoid cluttering dashboard)
    if config.get('logging.console_output', True):
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.WARNING)
        console_handler.setFormatter(console_formatter)
        root_logger.addHandler(console_handler)

    global logger
    logger = logging.getLogger(__name__)
    logger.info("Logging configured")


def signal_handler(sig, frame):
    """
    Handle shutdown signals gracefully.

    Args:
        sig: Signal number
        frame: Current stack frame
    """
    global manager, workers, dashboard, db, logger

    print("\n\n" + "=" * 100)
    print(" " * 35 + "SHUTDOWN INITIATED")
    print("=" * 100)

    if logger:
        logger.info("Received shutdown signal. Performing graceful shutdown...")

    # Stop dashboard
    if dashboard:
        print("\nStopping monitoring dashboard...")
        dashboard.stop()

    # Stop workers
    if workers:
        print("Stopping workers...")
        if hasattr(workers, 'stop_all'):
            workers.stop_all()
            workers.cleanup()
        else:
            for worker in workers.values() if isinstance(workers, dict) else workers:
                worker.stop()
                worker.cleanup()

    # Save checkpoint and stop manager
    if manager:
        print("Saving final checkpoint...")
        manager.save_checkpoint()
        manager.stop()

        # Print summary
        if dashboard:
            dashboard.print_summary()

    # Close database
    if db:
        print("Closing database...")
        db.close()

    print("\n" + "=" * 100)
    print(" " * 35 + "SHUTDOWN COMPLETE")
    print("=" * 100)

    sys.exit(0)


def parse_arguments():
    """
    Parse command line arguments.

    Returns:
        Parsed arguments
    """
    parser = argparse.ArgumentParser(
        description='Phoenix Bitcoin Puzzle Solver - Systematic private key search',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Start with default configuration
  python main.py

  # Load puzzles from CSV and start solving
  python main.py --load-puzzles puzzles.csv

  # Use custom configuration file
  python main.py --config custom_config.json

  # Set number of workers
  python main.py --workers 8

  # Run benchmark
  python main.py --benchmark

  # Resume from checkpoint
  python main.py --resume
        """
    )

    parser.add_argument(
        '--config',
        type=str,
        help='Path to configuration JSON file'
    )

    parser.add_argument(
        '--load-puzzles',
        type=str,
        metavar='CSV_FILE',
        help='Load puzzles from CSV file'
    )

    parser.add_argument(
        '--workers',
        type=int,
        metavar='N',
        help='Number of worker threads'
    )

    parser.add_argument(
        '--puzzle-id',
        type=int,
        metavar='ID',
        help='Solve specific puzzle by ID'
    )

    parser.add_argument(
        '--benchmark',
        action='store_true',
        help='Run performance benchmark'
    )

    parser.add_argument(
        '--resume',
        action='store_true',
        help='Resume from last checkpoint'
    )

    parser.add_argument(
        '--no-monitor',
        action='store_true',
        help='Disable monitoring dashboard'
    )

    parser.add_argument(
        '--log-level',
        type=str,
        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'],
        help='Set logging level'
    )

    parser.add_argument(
        '--verify-only',
        action='store_true',
        help='Verify existing solutions only'
    )

    return parser.parse_args()


def run_benchmark(config: Config) -> None:
    """
    Run performance benchmark.

    Args:
        config: Configuration instance
    """
    print("\n" + "=" * 100)
    print(" " * 35 + "PERFORMANCE BENCHMARK")
    print("=" * 100 + "\n")

    print("Testing cryptographic operations...")
    print(f"Backend: {utils.get_crypto_backend()}\n")

    # Benchmark key generation
    iterations = 1000
    print(f"Benchmarking {iterations} key generations...")

    kps = utils.benchmark_key_generation(iterations)

    print(f"\nResults:")
    print(f"  Keys per second: {kps:.2f}")
    print(f"  Time per key: {1000/kps:.4f} ms")

    # Estimate search times
    print(f"\nEstimated search times at {kps:.2f} keys/second:")
    print(f"  30-bit range (2^30 = ~1B keys): {2**30 / kps / 3600:.2f} hours")
    print(f"  40-bit range (2^40 = ~1T keys): {2**40 / kps / 86400:.2f} days")
    print(f"  50-bit range (2^50 = ~1P keys): {2**50 / kps / (86400*365):.2f} years")

    print("\n" + "=" * 100 + "\n")


def verify_solutions(db: Database) -> None:
    """
    Verify all existing solutions.

    Args:
        db: Database instance
    """
    from verification import verify_solution

    print("\n" + "=" * 100)
    print(" " * 35 + "SOLUTION VERIFICATION")
    print("=" * 100 + "\n")

    solutions = db.get_solutions()

    if not solutions:
        print("No solutions found in database.")
        return

    print(f"Verifying {len(solutions)} solutions...\n")

    valid_count = 0
    invalid_count = 0

    for solution in solutions:
        puzzle = db.get_puzzle_by_id(solution['puzzle_id'])

        if not puzzle:
            print(f"❌ Puzzle {solution['puzzle_id']} not found")
            invalid_count += 1
            continue

        puzzle_dict = {
            'id': puzzle['id'],
            'bit_level': puzzle['bit_level'],
            'target_address': puzzle['target_address'],
            'hash160': puzzle['hash160'],
        }

        solution_dict = {
            'private_key_dec': int(solution['private_key_dec']),
            'private_key_hex': solution['private_key_hex'],
            'public_key': solution['public_key'],
            'address': solution['address'],
        }

        is_valid = verify_solution(puzzle_dict, solution_dict)

        if is_valid:
            print(f"✓ Puzzle {solution['puzzle_id']}: Valid")
            valid_count += 1
        else:
            print(f"❌ Puzzle {solution['puzzle_id']}: INVALID")
            invalid_count += 1

    print(f"\n{'='*100}")
    print(f"Verification complete: {valid_count} valid, {invalid_count} invalid")
    print("=" * 100 + "\n")


def main():
    """Main entry point."""
    global manager, workers, dashboard, db, logger

    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Parse arguments
    args = parse_arguments()

    # Load configuration
    config = get_config(args.config)

    # Override config with command line arguments
    if args.workers:
        config.set('search.max_workers', args.workers)

    if args.log_level:
        config.set('logging.level', args.log_level)

    if args.no_monitor:
        config.set('monitoring.enabled', False)

    # Validate configuration
    if not config.validate():
        print("ERROR: Invalid configuration. Exiting.")
        sys.exit(1)

    # Setup logging
    setup_logging(config)
    logger = logging.getLogger(__name__)

    # Print banner
    print_banner()

    # Run benchmark if requested
    if args.benchmark:
        run_benchmark(config)
        return

    # Initialize database
    try:
        db = Database(config.get_database_path())
        logger.info("Database initialized")
    except Exception as e:
        print(f"ERROR: Failed to initialize database: {e}")
        sys.exit(1)

    # Verify solutions if requested
    if args.verify_only:
        verify_solutions(db)
        return

    # Load puzzles from CSV if provided
    if args.load_puzzles:
        print(f"\nLoading puzzles from {args.load_puzzles}...")
        manager_temp = PuzzleManager(db, config)
        count = manager_temp.load_puzzles_from_csv(args.load_puzzles)
        print(f"Loaded {count} puzzles.\n")

    # Print startup info
    print_startup_info(config, db)

    # Check if there are any puzzles to solve
    unsolved_puzzles = db.get_unsolved_puzzles()
    if not unsolved_puzzles:
        print("No unsolved puzzles found in database.")
        print("Use --load-puzzles option to load puzzles from a CSV file.")
        return

    print(f"Found {len(unsolved_puzzles)} unsolved puzzle(s).\n")

    # Initialize puzzle manager
    manager = PuzzleManager(db, config)
    manager.start()

    # Resume from checkpoint if requested
    if args.resume or config.should_auto_resume():
        print("Attempting to resume from checkpoint...")
        if manager.load_checkpoint():
            print("✓ Resumed from checkpoint\n")
        else:
            print("No checkpoint found, starting fresh\n")

    # Initialize worker pool
    print(f"Initializing {config.get_max_workers()} worker(s)...")
    worker_pool = WorkerPool(db, config, manager)
    workers = worker_pool.workers

    # Register workers with manager
    for worker_id, worker in workers.items():
        manager.register_worker(worker_id, {'id': worker_id})

    # Initialize monitoring dashboard
    if config.is_monitoring_enabled():
        dashboard = MonitoringDashboard(manager, config, workers)
        dashboard.start()

    # Start workers
    print("Starting workers...\n")

    try:
        # Main solving loop
        for worker_id, worker in workers.items():
            worker.start()

            # Get puzzle assignment
            puzzle = manager.get_next_puzzle_assignment(worker_id)

            if puzzle:
                logger.info(f"Worker {worker_id} assigned puzzle {puzzle['id']}")

                # Setup callbacks
                def progress_callback(worker_id, puzzle_id, keys_checked):
                    manager.update_progress(worker_id, puzzle_id, 0, keys_checked)

                def solution_callback(worker_id, puzzle_id, solution):
                    manager.submit_solution(worker_id, puzzle_id, solution)

                worker.set_progress_callback(progress_callback)
                worker.set_solution_callback(solution_callback)

                # Start solving in main thread (for single worker)
                # For multiple workers, this should be threaded
                solution = worker.solve_puzzle(puzzle)

                if solution:
                    print(f"\n{'='*100}")
                    print(" " * 40 + "SOLUTION FOUND!")
                    print("=" * 100)
                    manager.submit_solution(worker_id, puzzle['id'], solution)

        # Keep alive for monitoring
        if config.is_monitoring_enabled():
            try:
                while manager.is_running():
                    time.sleep(1)
            except KeyboardInterrupt:
                pass

    except KeyboardInterrupt:
        logger.info("Keyboard interrupt received")

    except Exception as e:
        logger.error(f"Fatal error in main loop: {e}", exc_info=True)
        print(f"\nERROR: {e}")

    finally:
        # Cleanup is handled by signal_handler
        signal_handler(signal.SIGTERM, None)


if __name__ == "__main__":
    main()
