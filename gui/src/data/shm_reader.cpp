#include "data/shm_reader.h"

#include <sys/mman.h>

ShmReader::~ShmReader() { detach(); }

void ShmReader::detach() {
	if (shm_) munmap((void *)shm_, sizeof(obs_shm));
	shm_ = nullptr;
}

void ShmReader::poll(MetricStore &store) {
	if (!shm_) {
		shm_ = obs_shm_open_ro();
		if (!shm_) { st_.connected = false; st_.heartbeat_age_s = -1; return; }
		epoch_ = 0;
	}
	if (!obs_shm_compatible(shm_)) {
		st_.connected = false;
		st_.incompatible = true;
		detach();
		return;
	}
	st_.incompatible = false;
	st_.connected = true;
	st_.writer_pid = shm_->hdr.writer_pid;

	// Writer restarted (new epoch): forget everything and start over.
	if (shm_->hdr.writer_epoch != epoch_) {
		if (epoch_ != 0) { st_.restarts++; store.reset(); }
		epoch_ = shm_->hdr.writer_epoch;
		rseq_ = eseq_ = 0;
		fresh_ = true;
	}

	double age = (double)(obs_now_ns() - __atomic_load_n(&shm_->hdr.heartbeat_ns, __ATOMIC_RELAXED)) * 1e-9;
	st_.heartbeat_age_s = age;
	// Writer died and a new one may have re-created the name: re-map.
	if (age > 3.0) {
		const obs_shm *n = obs_shm_open_ro();
		if (n) { detach(); shm_ = n; if (!obs_shm_compatible(shm_)) return; }
	}

	uint64_t w = __atomic_load_n(&shm_->hdr.write_seq, __ATOMIC_ACQUIRE);
	if (w < rseq_) rseq_ = 0;  // sequence went backwards: restart
	if (w - rseq_ > OBS_RING_CAP) {
		if (!fresh_) st_.overruns += w - rseq_ - OBS_RING_CAP;
		rseq_ = w - OBS_RING_CAP;
	}
	for (; rseq_ < w; rseq_++) {
		obs_interval r;
		if (obs_read_interval(shm_, rseq_, &r) == 0) { store.add(r); st_.records++; }
		else st_.overruns++;
	}

	uint64_t ew = __atomic_load_n(&shm_->hdr.event_write_seq, __ATOMIC_ACQUIRE);
	if (ew < eseq_) eseq_ = 0;
	if (ew - eseq_ > OBS_EVENT_CAP) eseq_ = ew - OBS_EVENT_CAP;
	for (; eseq_ < ew; eseq_++) {
		obs_event e;
		if (obs_read_event(shm_, eseq_, &e) == 0) { store.add_event(e); st_.events++; }
	}
	fresh_ = false;
}
