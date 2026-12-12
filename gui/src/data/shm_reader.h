// ShmReader: attaches (read-only) to the observer's shared-memory segment and
// copies new records into the MetricStore. Never blocks, never takes a lock.
#pragma once
#include <cstdint>

#include "data/metric_store.h"

struct ReaderStatus {
	bool connected = false;      // segment mapped and compatible
	bool incompatible = false;   // magic/version/size mismatch
	int writer_pid = 0;
	double heartbeat_age_s = -1; // seconds since observer last published
	uint64_t records = 0;        // intervals consumed
	uint64_t events = 0;
	uint64_t overruns = 0;       // records lost (we were too slow / torn)
	uint32_t restarts = 0;       // writer restarts seen
};

class ShmReader {
public:
	~ShmReader();
	void poll(MetricStore &store);
	const ReaderStatus &status() const { return st_; }

private:
	void detach();
	const obs_shm *shm_ = nullptr;
	uint64_t epoch_ = 0, rseq_ = 0, eseq_ = 0;
	bool fresh_ = true;
	ReaderStatus st_;
};
