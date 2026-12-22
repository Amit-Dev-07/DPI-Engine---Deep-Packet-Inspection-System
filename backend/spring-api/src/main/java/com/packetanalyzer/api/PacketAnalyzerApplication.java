package com.packetanalyzer.api;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class PacketAnalyzerApplication {
    public static void main(String[] args) {
        SpringApplication.run(PacketAnalyzerApplication.class, args);
    }
}
